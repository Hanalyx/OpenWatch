# Kensa evidence signing vectors

Copied unchanged from `github.com/Hanalyx/kensa@v0.13.0`,
`internal/evidence/testdata/` (module hash
`h1:KtPA/FJpKPgtj9Qb0sCUt+uFMR5OQsFAzzOQ6RRPt3s=`). Do not edit them; replace
them only with a later Kensa release's files and record the source here.

| File | SHA-256 | Kensa's description |
|---|---|---|
| `v1-vectors.json` | `dba0fa668e3456c5967d7eb44fca348d512fce8aa6badc9bafadad225c56dcb3` | Historical v1 evidence from the released v0.12.0 signer |
| `v2-vectors.json` | `fb8f6067871b12f6a6fa73c9f78dc77694c8729b261a87c52826469179d7bd6e` | v2 vectors derived independently in Python from the same inputs |
| `numeric-vectors.json` | `7482b97fc2df8e598c57b09960c742aeacd4f646384bb7fa86677f2d50332f35` | Nine numeric spellings per version, including exponent, fraction and integers at and beyond 2^53 |

Each vector holds the input envelope, the public key, the canonical and
domain-tagged bytes, the signature and the canonical hash. The signing seed is
public test data published by Kensa, never an operational key.

OpenWatch pins Kensa v0.12.0, which cannot verify v2. These files let
`evidencecheck` prove it reproduces Kensa's v1 and v2 signing contract byte
for byte, and give the `system-remediation-evidence` tests signed envelopes
with known numeric spellings.

## distinct-transaction-vectors.json

Every published vector signs transaction `11111111-2222-3333-4444-555555555555`,
so none can show that a signature belongs to the journal row it is stored on.
This file holds two v2 envelopes that sign different transaction ids:

| Name | Source vector | Signed transaction id |
|---|---|---|
| `v2/distinct-a-number-exponent` | `v2/number-exponent` (`1e20`) | `0b7e2f10-5c4d-4e3a-8f21-6d9c0a1b2c3d` |
| `v2/distinct-b-inexact-large-integer` | `v2/inexact-large-integer` (`9007199254740993`) | `5d1c9e8a-2b3f-4a6d-9c7e-1f0a2b3c4d5e` |

SHA-256 `d843ef66897a9a147a62e3b1651f8ac70f2d210ac72232456def8423de60b4f4`.
Generated 2026-12-04 in a scratch copy of Kensa v0.13.0 by a test in
`internal/evidence` that decoded each source vector with `UseNumber`, set the
transaction id, signed it with Kensa's own `evidence.New` signer and the public
test seed, and verified it with Kensa before and after serialization. The
v0.13.0 `kensa verify` command also reports both valid. The generator is kept
in OpenWatch's `.workflow/scratch/ow-97-2026-12-04/criteria-r2/`.

## v1-negative-zero-vector.json

One v1 envelope, `v1/negative-zero`, whose pre-state number is negative zero
(`-0`). PostgreSQL JSONB stores `-0` as `0`, so a row holding only its JSONB
projection carries a different value than Kensa signed. That is the
historical v1 case where the legacy projection does not verify.

SHA-256 `d8ffb4fb70ffa1dcad4e2ba95726fa25dd2f8bea23b5726656f3ca413e2e4638`.
Generated 2026-12-04 in a scratch copy of Kensa v0.12.0, the released v1
signer, by a test in `internal/evidence`. It decoded `v1/integer` from
`numeric-vectors.json` with `UseNumber`, set the number to float64 negative
zero, signed it with Kensa's own `evidence.New` signer and the public test
seed, and verified it with Kensa before and after serialization. The v0.12.0
`kensa verify` and the v0.13.0 `kensa verify --accept-legacy-v1` both report
the envelope VALID and its JSONB projection INVALID. The generator is kept in
OpenWatch's `.workflow/scratch/ow-97-2026-12-04/criteria-r4/`.
