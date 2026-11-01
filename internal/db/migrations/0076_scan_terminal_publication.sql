-- +goose Up
-- Protected scan publication is ordered by durable tickets, not wall clocks.
CREATE TABLE scan_read_heads (
 host_record_id UUID PRIMARY KEY,
 issued_seq BIGINT NOT NULL DEFAULT 0 CHECK(issued_seq>=0),
 terminal_seq BIGINT NOT NULL DEFAULT 0 CHECK(terminal_seq>=0 AND terminal_seq<=issued_seq),
 published_seq BIGINT NOT NULL DEFAULT 0 CHECK(published_seq>=0 AND published_seq<=terminal_seq),
 last_terminal_scan_id UUID REFERENCES scan_runs(id) ON DELETE RESTRICT,
 last_published_scan_id UUID REFERENCES scan_runs(id) ON DELETE RESTRICT,
 CHECK((terminal_seq=0)=(last_terminal_scan_id IS NULL)),
 CHECK(published_seq=0 OR last_published_scan_id IS NOT NULL)
);
CREATE TABLE scan_read_claims (
 id UUID PRIMARY KEY,
 scan_id UUID NOT NULL,
 lease_token UUID NOT NULL,
 host_record_id UUID NOT NULL REFERENCES scan_read_heads(host_record_id) ON DELETE RESTRICT,
 sequence BIGINT NOT NULL CHECK(sequence>0),
 UNIQUE(scan_id,lease_token),
 UNIQUE(host_record_id,sequence),
 UNIQUE(id,scan_id,lease_token,host_record_id,sequence)
);
CREATE TABLE scan_terminal_receipts (
 scan_id UUID PRIMARY KEY REFERENCES scan_runs(id) ON DELETE RESTRICT,
 lease_token UUID NOT NULL,
 host_record_id UUID NOT NULL,
 claim_id UUID,
 sequence BIGINT,
 request_bytes BYTEA NOT NULL CHECK(octet_length(request_bytes) BETWEEN 21 AND 1048576),
 request_sha256 BYTEA NOT NULL CHECK(request_sha256=sha256(request_bytes)),
 decision TEXT NOT NULL CHECK(decision IN ('completed','refused','failed','superseded')),
 effects JSONB NOT NULL CHECK(jsonb_typeof(effects)='object' AND octet_length(effects::text)<=1048576),
 signal_claimed_at TIMESTAMPTZ,
 CHECK((claim_id IS NULL)=(sequence IS NULL)),
 CHECK(sequence IS NULL OR sequence>0),
 CHECK(decision<>'completed' OR claim_id IS NOT NULL),
 CHECK(substring(request_bytes FROM 1 FOR octet_length(convert_to('OW-SCAN-TERMINAL/v1','UTF8'))+1)=convert_to('OW-SCAN-TERMINAL/v1','UTF8')||decode('00','hex')),
 FOREIGN KEY(claim_id,scan_id,lease_token,host_record_id,sequence)
  REFERENCES scan_read_claims(id,scan_id,lease_token,host_record_id,sequence) ON DELETE RESTRICT
);
ALTER TABLE scan_runs ADD COLUMN protected_read JSONB;
-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_diagnostic_valid(d JSONB) RETURNS BOOLEAN
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE k TEXT;
BEGIN
 IF d IS NULL THEN RETURN true; END IF;
 IF jsonb_typeof(d)<>'object' OR d->'version' IS DISTINCT FROM '1'::jsonb OR octet_length(d::text)>1048576 THEN RETURN false; END IF;
 FOREACH k IN ARRAY ARRAY['commands','attempts','password_writes','supported','unsupported'] LOOP
  IF d ? k AND (jsonb_typeof(d->k)<>'number' OR d->>k !~ '^[0-9]+$' OR (d->>k)::numeric>9223372036854775807) THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END $$;
-- +goose StatementEnd
ALTER TABLE scan_runs ADD CONSTRAINT scan_protected_read_valid CHECK(openwatch_scan_diagnostic_valid(protected_read));

-- The only public current-scan selection rule. The legacy branch is also used
-- to seed an absent head, so initialization cannot drift from read selection.
-- +goose StatementBegin
CREATE FUNCTION corpus_current_scan(p_host UUID)
RETURNS TABLE(scan_id UUID,selection_state TEXT) LANGUAGE sql STABLE AS $$
 SELECT CASE
   WHEN h.host_record_id IS NULL THEN legacy.id
   WHEN h.last_published_scan_id IS NULL THEN NULL::uuid
   WHEN sr.id IS NOT NULL AND (h.published_seq=0 OR c.id IS NOT NULL) THEN sr.id
   ELSE NULL::uuid END,
  CASE
   WHEN h.host_record_id IS NULL THEN CASE WHEN legacy.id IS NULL THEN 'none' ELSE 'legacy' END
   WHEN h.last_published_scan_id IS NULL THEN CASE WHEN h.published_seq=0 THEN 'none' ELSE 'integrity_error' END
   WHEN sr.id IS NULL OR (h.published_seq>0 AND c.id IS NULL) THEN 'integrity_error'
   WHEN h.published_seq=0 THEN 'legacy' ELSE 'protected' END
 FROM (VALUES (1)) AS singleton(n)
 LEFT JOIN scan_read_heads h ON h.host_record_id=p_host
 LEFT JOIN LATERAL (
  SELECT old.id FROM scan_runs old WHERE h.host_record_id IS NULL AND old.host_id=p_host AND old.status='completed'
   ORDER BY old.finished_at DESC NULLS LAST,old.id DESC LIMIT 1
 ) legacy ON true
 LEFT JOIN scan_runs sr ON sr.id=h.last_published_scan_id AND sr.host_id=p_host AND sr.status='completed'
 LEFT JOIN scan_terminal_receipts r ON r.scan_id=sr.id AND r.host_record_id=p_host AND r.sequence=h.published_seq AND r.decision='completed'
 LEFT JOIN scan_read_claims c ON c.id=r.claim_id AND c.scan_id=r.scan_id AND c.lease_token=r.lease_token
  AND c.host_record_id=r.host_record_id AND c.sequence=r.sequence;
$$;
-- +goose StatementEnd

-- Backfill only legacy anchors. No historical timestamps or verdicts change.
INSERT INTO scan_read_heads(host_record_id,last_published_scan_id)
 SELECT h.id,c.scan_id FROM hosts h CROSS JOIN LATERAL corpus_current_scan(h.id) c;

CREATE OR REPLACE VIEW host_rule_state_current AS
 SELECT hrs.* FROM host_rule_state hrs
 WHERE hrs.last_scan_id=(SELECT c.scan_id FROM corpus_current_scan(hrs.host_id) c);

-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_head_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE anchor UUID;
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN RAISE EXCEPTION 'scan publication heads are retained'; END IF;
 IF TG_OP='INSERT' THEN
  SELECT c.scan_id INTO anchor FROM corpus_current_scan(NEW.host_record_id) c;
  IF NEW.issued_seq<>0 OR NEW.terminal_seq<>0 OR NEW.published_seq<>0 OR NEW.last_terminal_scan_id IS NOT NULL
   OR NEW.last_published_scan_id IS DISTINCT FROM anchor THEN RAISE EXCEPTION 'invalid legacy publication anchor'; END IF;
 ELSE
  IF NEW.host_record_id<>OLD.host_record_id OR NEW.issued_seq<OLD.issued_seq
   OR NEW.issued_seq::numeric>OLD.issued_seq::numeric+1 OR NEW.terminal_seq<OLD.terminal_seq
   OR NEW.published_seq<OLD.published_seq THEN RAISE EXCEPTION 'scan sequence cannot reset or skip issue'; END IF;
  IF NEW.published_seq=OLD.published_seq AND NEW.last_published_scan_id IS DISTINCT FROM OLD.last_published_scan_id
   THEN RAISE EXCEPTION 'publication pointer needs a new sequence'; END IF;
  IF NEW.terminal_seq=OLD.terminal_seq AND NEW.last_terminal_scan_id IS DISTINCT FROM OLD.last_terminal_scan_id
   THEN RAISE EXCEPTION 'terminal pointer needs a new sequence'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER scan_head_guard BEFORE INSERT OR UPDATE OR DELETE ON scan_read_heads FOR EACH ROW EXECUTE FUNCTION openwatch_scan_head_guard();
CREATE TRIGGER scan_head_truncate BEFORE TRUNCATE ON scan_read_heads EXECUTE FUNCTION openwatch_scan_head_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_claim_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'scan claims are immutable and retained';
END $$;
-- +goose StatementEnd
CREATE TRIGGER scan_claim_guard BEFORE UPDATE OR DELETE ON scan_read_claims FOR EACH ROW EXECUTE FUNCTION openwatch_scan_claim_guard();
CREATE TRIGGER scan_claim_truncate BEFORE TRUNCATE ON scan_read_claims EXECUTE FUNCTION openwatch_scan_claim_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_receipt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN RAISE EXCEPTION 'scan receipts are retained'; END IF;
 IF (to_jsonb(NEW)-'signal_claimed_at') IS DISTINCT FROM (to_jsonb(OLD)-'signal_claimed_at')
  OR OLD.signal_claimed_at IS NOT NULL OR NEW.signal_claimed_at IS NULL
  THEN RAISE EXCEPTION 'scan receipt is immutable'; END IF;
 IF NOT EXISTS(SELECT 1 FROM scan_read_heads h WHERE h.host_record_id=NEW.host_record_id
  AND h.terminal_seq=NEW.sequence AND h.last_terminal_scan_id=NEW.scan_id)
  THEN RAISE EXCEPTION 'signal claim needs current terminal receipt'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER scan_receipt_guard BEFORE UPDATE OR DELETE ON scan_terminal_receipts FOR EACH ROW EXECUTE FUNCTION openwatch_scan_receipt_guard();
CREATE TRIGGER scan_receipt_truncate BEFORE TRUNCATE ON scan_terminal_receipts EXECUTE FUNCTION openwatch_scan_receipt_guard();

-- Validate the final state, after run, receipt and pointer writes have staged.
-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_order_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE h scan_read_heads%ROWTYPE; target UUID; expected BIGINT; r scan_terminal_receipts%ROWTYPE;
BEGIN
 target:=NEW.host_record_id;
 SELECT * INTO h FROM scan_read_heads WHERE host_record_id=target;
 IF FOUND THEN
  SELECT COALESCE(max(c.sequence),0) INTO expected FROM scan_read_claims c WHERE c.host_record_id=target;
  IF h.issued_seq<>expected THEN RAISE EXCEPTION 'issued head lacks matching claim'; END IF;
  IF h.terminal_seq>0 AND NOT EXISTS(SELECT 1 FROM scan_terminal_receipts x WHERE x.scan_id=h.last_terminal_scan_id
   AND x.host_record_id=target AND x.sequence=h.terminal_seq AND x.decision<>'superseded') THEN RAISE EXCEPTION 'terminal head lacks matching receipt'; END IF;
  IF EXISTS(SELECT 1 FROM corpus_current_scan(target) c WHERE c.selection_state='integrity_error') THEN RAISE EXCEPTION 'invalid scan publication pointer'; END IF;
 END IF;
 IF TG_TABLE_NAME='scan_terminal_receipts' THEN
  SELECT * INTO r FROM scan_terminal_receipts x WHERE x.scan_id=NEW.scan_id;
  IF NOT EXISTS(SELECT 1 FROM scan_runs sr WHERE sr.id=r.scan_id AND sr.host_id=r.host_record_id
    AND sr.status=CASE WHEN r.decision='completed' THEN 'completed' ELSE 'failed' END)
    THEN RAISE EXCEPTION 'receipt does not match terminal run'; END IF;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER scan_head_order AFTER INSERT OR UPDATE ON scan_read_heads DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_scan_order_check();
CREATE CONSTRAINT TRIGGER scan_claim_order AFTER INSERT ON scan_read_claims DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_scan_order_check();
CREATE CONSTRAINT TRIGGER scan_receipt_order AFTER INSERT ON scan_terminal_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_scan_order_check();

-- +goose StatementBegin
CREATE FUNCTION openwatch_scan_run_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.protected_read IS NOT NULL AND OLD.status IN ('completed','failed'))
  OR EXISTS(SELECT 1 FROM scan_terminal_receipts r WHERE r.scan_id=OLD.id) THEN
  IF NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION 'protected terminal run is immutable'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER scan_run_terminal_guard BEFORE UPDATE ON scan_runs FOR EACH ROW EXECUTE FUNCTION openwatch_scan_run_guard();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM scan_read_heads) OR EXISTS(SELECT 1 FROM scan_read_claims)
 OR EXISTS(SELECT 1 FROM scan_terminal_receipts) OR EXISTS(SELECT 1 FROM scan_runs WHERE protected_read IS NOT NULL)
 THEN RAISE EXCEPTION 'cannot discard retained scan ordering or diagnostics'; END IF;
END $$;
-- +goose StatementEnd
CREATE OR REPLACE VIEW host_rule_state_current AS
 SELECT hrs.* FROM host_rule_state hrs WHERE hrs.last_scan_id=(SELECT sr.id FROM scan_runs sr
 WHERE sr.host_id=hrs.host_id AND sr.status='completed' ORDER BY sr.finished_at DESC NULLS LAST,sr.id DESC LIMIT 1);
DROP FUNCTION corpus_current_scan(UUID);
DROP TRIGGER scan_run_terminal_guard ON scan_runs;
DROP FUNCTION openwatch_scan_run_guard();
DROP TABLE scan_terminal_receipts;
DROP TABLE scan_read_claims;
DROP TABLE scan_read_heads;
DROP FUNCTION openwatch_scan_order_check();
DROP FUNCTION openwatch_scan_receipt_guard();
DROP FUNCTION openwatch_scan_claim_guard();
DROP FUNCTION openwatch_scan_head_guard();
ALTER TABLE scan_runs DROP COLUMN protected_read;
DROP FUNCTION openwatch_scan_diagnostic_valid(JSONB);
