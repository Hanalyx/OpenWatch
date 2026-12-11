# AGENTS.md: contributor and AI-assistant guide

This is the **tracked, reviewed** orientation for anyone (human or AI) working in
this repo. It is intentionally short and points at authoritative, tracked
sources rather than restating them. Restated facts rot. For live counts
(version, package count, spec count) run **`scripts/repo-facts.sh`** instead of
trusting a number written here.

> **Note on two local-only paths, `CLAUDE.md` and `docs/engineering/`.** Both
> are gitignored. `CLAUDE.md` and everything
> under `docs/engineering/` are **gitignored / local-only** by policy
> (`.gitignore`), so they are not reviewed and may drift per-machine. Treat them
> as personal scratch, not shared truth. Durable guidance that should be shared
> belongs **here** or in the tracked docs referenced below.

## What OpenWatch is

A single Go binary (`github.com/Hanalyx/openwatch`, Go 1.26) that serves a REST
API plus an embedded React 19 SPA over HTTPS, backed by **PostgreSQL only** (no
MongoDB, Redis, or Celery). Compliance scanning is the **Kensa** engine
(SSH-based, native YAML rules), integrated as a Go dependency. OpenSCAP/`oscap`
is not used. See [README.md](README.md) and [docs/guides/](docs/guides/) for the
product-level picture.

## Repo layout

```
cmd/openwatch/     main.go — serve | worker | migrate; the .With chain wires services
internal/<concern> one Go package per concern (import the package, not its files)
api/openapi.yaml   OpenAPI contract (source of truth); `make generate-api` regenerates
                   internal/server/api/server.gen.go + frontend/src/api/schema.d.ts
specs/             behavioral specs (.spec.yaml) — the SSOT, indexed by specter.yaml
frontend/          React 19 + TanStack Router/Query + Vite (dev port 5173)
packaging/         native RPM/DEB build; version.env is the single version source
Makefile, specter.yaml, sqlc.yaml, .golangci.yml, api/oapi-codegen.yaml
```

For a per-package responsibility map, read the package doc comments under
`internal/` and the specs in `specs/`. (A prose architecture manifest may exist
locally at `docs/engineering/ARCHITECTURE.md`, but it is not tracked.)

## Approval and execution policy

Owner direction, 2026-10-29: proceed with the agreed work without asking for
approval at each step. Ask only for:

1. A high-judgment decision with no plausible good answer. Explain the options,
   their consequences and the unresolved choice.
2. Release-version preparation for audit or testing. Obtain approval before
   starting that release work.

Within the agreed scope, continue through specs, recorded failing tests, code,
review corrections, normal hooks, local commits and validation. Routine fixes,
source-lock updates and audited scanner metadata maintenance do not need a new
approval. Audit baseline changes without weakening scanner rules or thresholds.
Do not bypass checks, branch protection or tool permission controls.

This direction supersedes older routine approval checkpoints and execution
pauses. A later explicit stop or scope limit still applies. Report milestones,
failures and material changes in the delivery board without waiting for a status
request. Keep local review, commit, merge and release evidence distinct.

## Build, run, test

```bash
make build && ./dist/openwatch serve                                   # API+SPA on :8443
cd frontend && npm install && npm run dev                              # Vite HMR on :5173
```

Before pushing, run the strict local gate:

```bash
python3 -S scripts/ci-strict.py   # or: make ci-strict (make ci-local is an alias)
```

Its first gate, `internal-ids`, fails the run on an internal tracker id in the
branch name, in a commit message not on `origin/main`, or in the pull request
title and description files given with `--pr-title-file FILE` and
`--pr-body FILE`. The branch is the one you are on unless you pass `--branch`;
on a detached HEAD without it, the gate fails. See `.github/BRANCH_MANAGEMENT.md`.

It checks every prerequisite first: a `_test` database, the pinned Specter and
golangci-lint versions, lockfile-matching `node_modules`, the packaging tools, and
a running Docker daemon for the sshd container tests.
Then it runs the gates and reports passed, failed and not-run tests. Exit 0 is
COMPLETE, 1 FAILED, 3 INCOMPLETE (something required did not run, even if you
accepted the gap with `--allow-not-run`), and 4 REFUSED (another run holds the
lock). `make` turns every failure into exit 2, so run the script directly when you
need the code. For quick feedback while editing, `make ci-quick`, which is not CI.

The default run tests the checkout as it is: HEAD plus every uncommitted change, and
any ignored source file on disk. It says so, and it is not evidence about a commit.
For a pull request or release, run it on the commit:

```bash
python3 -S scripts/ci-strict.py --commit --pr-title-file pr-title.txt --pr-body pr-body.md   # or: make ci-strict-commit
```

That runs every gate in a clean export of HEAD outside your checkout, so a file you
forgot to commit, or one an ignore rule dropped, cannot make it pass. Only this
result is readiness evidence for the commit.

Narrower targets: `make check` (vet/lint/vuln/test-race), `make check-generated`
(OpenAPI drift), `make spec-check` (Specter gates), `make test` /
`make test-integration` (needs a `_test` DB via `OPENWATCH_TEST_DSN`; never point
tests at a non-`_test` database). See [CONTRIBUTING.md](CONTRIBUTING.md) for the
full workflow and the pre-commit / pre-push hooks.

## OpenAPI-first (and the drift gate)

`api/openapi.yaml` is the contract. After editing it, run
`make generate-api generate-api-types` and commit the regenerated
`internal/server/api/server.gen.go` and `frontend/src/api/schema.d.ts`. CI fails
if they drift (the "Verify generated … in sync" steps). The generator
(oapi-codegen) is **pinned** in the Makefile and the embedded-spec blob is
**off** (see `api/oapi-codegen.yaml`) so regeneration is byte-deterministic, so
don't turn embedded-spec back on without reading the comment there.

## Spec-driven development (Specter)

Specs in `specs/` are the SSOT; the registry is [specter.yaml](specter.yaml).
Every acceptance criterion (`AC-NN`) must be covered by a test carrying a literal
`// @spec <id>` + `// @ac AC-NN` annotation, AND the test's own runner-visible
name must contain the literal token `<spec-id>/AC-NN`: `t.Run("<spec-id>/AC-NN",
…)` in Go, and the test title in Vitest. Both halves are required and neither
substitutes for the other. The token has to be a literal, so
`t.Run("<spec-id>/AC-"+n, …)` does not count: a static scan cannot see it, and
the point is that a reader can find the evidence behind a criterion.

Put the `// @ac` on the test, never in a file-header index, and give the
directive its own line: trailing prose after the id is read as part of the id.

Two upstream scanner defects are worked around in `frontend/tests/`. A regex or
string literal holding an unbalanced `(`/`{` or a quote makes Specter lose its
place for the rest of the file, so a few literals are written with `\x28`,
`\x7b`, `\x27` and `\x22`, which are the same characters to the regex engine
(SP-OW-083). And Specter does not scan `.test.tsx` at all, so `make spec-check`
does that check locally (SP-OW-082). Both are temporary.

### Concrete criteria for an API operation

A criterion about an HTTP operation carries `inputs` and `expected_output` in
this shape. The models are `api-auth` AC-10 (success), AC-16 (rejection),
AC-02 (a rejection with an audit event) and AC-08 (a success that changes
stored state).

- **One outcome per criterion.** A criterion describes a success or a
  rejection, never both. A rejection gets its own id.
- **`inputs`** names the `operation` (the OpenAPI `operationId`), the `request`
  (method, path, and the credentials sent, or `none`), the `caller`, and any
  other starting state, with concrete values.
- **Named cases.** Several inputs that share one promise go under
  `inputs.cases`, one named case each. Add a case when it can fail on its
  own, as the admin caller does for `role`.
- **`expected_output`** gives `status` as a number (`401`, not `"401"`), the
  `schema` the contract declares for that status, the promised `body` fields
  with their values in the contract's nesting (`error: {code: auth.required}`),
  and the fields that must be `absent`.
- **References.** A value that starts with `$` is a path into `inputs`,
  looked up first in the named case and then in the shared inputs
  (`email: $caller.email`). Any other value is a literal. A reference that
  does not resolve is an error, so a misspelled one is caught. An input may
  refer to another input (`refresh_token: $login.refresh_token`). Every
  reference must resolve wherever it appears: in `inputs`, including the
  request, and in `expected_output`, including a `then` request. An input
  that leads back to itself, directly or through other inputs, is an error.
- **A literal that starts with `$`.** Double the first `$`. A value that
  starts with `$$` is a literal with one `$` removed, and is never resolved.
  A display name that is the text `$caller.id` is written
  `display_name: $$caller.id`, and a reference to it, such as
  `$caller.display_name`, yields `$caller.id`.
- **Generated values.** A value the setup creates, such as a new user's id,
  is declared where the case defines it as `{generated: <source>}`
  (`id: {generated: users.id}`). The test binds it when it creates the
  value and compares the response with what it bound.
- **Values the request creates.** In `expected_output`, a new value such as
  a rotated token is `{generated: <operation>.<field>}`. Add
  `differs_from: $<path>` when it must differ from an input
  (`refresh_token: {generated: postAuthRefresh.refresh_token, differs_from:
  $login.refresh_token}`). `$response.<path>` refers to this request's
  response, so no input may be named `response`. A `$response.body.<path>`
  must name a field that `expected_output.schema` declares.
- **Effects beyond the response.** `audit` lists the events the request
  records, matched by its correlation id, each with its `action`, `count`
  and promised `detail` fields (AC-02). `state` gives stored rows after the
  request, keyed by table, each naming its row by an input and listing the
  promised columns (AC-08). Each entry is a fact the integration test reads
  from the database. A column that stores another row's id names that row
  by its value: in AC-08, `rotated_to: $response.body.refresh_token` means
  the old row's `rotated_to_id` holds the id of the row whose token is the
  returned refresh token. `then` is a later request and the `status` and
  `schema` it must get, for a promise about what happens next (AC-08).
- **Independent fixtures.** Give each promised value a fixture that no other
  input can produce. An email that is the username plus a domain cannot show
  that the handler returns the stored email. A value that depends on who
  calls or which account the request names, such as a role, needs at least
  two cases that differ in it: with one case, a handler that always returns
  that case's value passes. AC-08 uses a viewer and an ops_lead account,
  and both sign in before either refreshes.
- **The test** checks the schema's required fields and every value under
  `expected_output`, in every named case. Show with a mutation run that it
  fails when each promised value breaks. It reads `state` before any `then`
  request, since that request can change it. It checks each field's
  declared type and enum, since Go decodes JSON `null` into a string without
  error, and it verifies a returned token with the server's own verifier.
  Its failure messages give the status, the field and the JSON type found,
  never a value the server sent: a body can hold a token, and a wrong value
  can nest one.
- Do not add `outcome`, `comparison` or other proposed Specter keys while the
  pin is 0.15.3; its schema rejects them.

CI runs one gate, `scripts/specter-gate.py`, which `make spec-check` runs too so
the two cannot drift. It pins the Specter version from `.specter-version`,
fails a spec file whose id no domain in `specter.yaml` lists and a listed id
with no spec file (an unlisted spec's criteria are ungated), rejects every
annotation ERROR and WARNING (info is not blocking), and requires 100%
**structural** coverage. Do not gate on `specter check --test`'s exit
status alone: it exits 0 with warnings present. Do not gate on the reported
counts alone either: a failed run can still print zeroed counters. Outcome coverage stays a separate CI step
(`specter sync`; the annotated test must pass). Run `make spec-check` locally
first. If the spec and code disagree, the (human-approved) spec wins.

## Standards that trip people up

- **`gofmt -s` before committing.** CI lint is strict; `go vet`/`build` pass on
  unformatted code, so run `gofmt -l` on touched files yourself.
- **No emojis anywhere in code, config, specs, or docs** (YAML and encoding
  hazards; CI fails the build on emojis in Markdown).
- **No em dashes in docs or user-facing UI copy.** Restructure with periods,
  colons, or parentheses. Commit messages are unaffected.
- **Developer docs follow the Hanalyx style guide**, and CI enforces its hard
  rules. `make docs-style` is the one gate: the pre-commit hook and the "Doc
  Style" job both run that target, so all three see the same policy. It checks
  every tracked file the checker supports, which is Markdown, YAML, JSON and
  whole-line source comments, not only the files you changed. The sweep takes
  about four seconds. It is deliberately not `--changed`: that mode resolves a
  commit range, so it cannot see your working tree, and it once reported 182
  files clean while an edited file carried a real violation. Files git ignores
  are outside the gate, including the extensionless roadmap documents under
  the gitignored, local-only `docs/engineering/roadmap/`. The gates are: no em dashes, no emojis, no AI
  speak (hype adjectives, filler openers, padding verbs such as `leverage` and
  `utilize`), US English, and a per-file reading level. Write "we" only for real
  team actions, never for the product, and state capabilities as team facts with
  numbers. The guide is the source of truth and lives in the Hanalyx Context
  Plane at `dev/DEVELOPER_DOCUMENTATION_STYLE_GUIDE`; the shared checker lives
  at `dev/tools/doc-style-check`. **The adopted checker version is pinned in
  `.doc-style-version`**, and the gate refuses to scan with a checker that
  disagrees with it. That pin is the single source: no Makefile target, workflow
  or hook repeats the number. It exists because the checker is refetched whole
  on an upgrade, and a superseded copy once stayed authoritative here for a
  month while four already-fixed defects were live. Change the pin only together
  with the checker, and re-derive `READING_GATE` when you do, because a new
  version can change what the grades mean. Fix a finding rather than suppress
  it. A cleared term can carry `<!-- doc-style: allow -->` on its line, with a
  reason.
- **Security is not optional**: parameterized SQL only, argument-list exec (never
  a shell), RBAC + license gates on handlers, audit auth/authz events, secrets
  from env/files only. `.golangci.yml` forbidigo encodes several of these
  (context-carrying `slog`, no `http.DefaultClient`, no raw job-queue INSERTs).
- **UUIDs, not integers**, for primary keys. The frontend holds no auth token:
  browser sessions are HttpOnly cookies (`openwatch_session`, `openwatch_refresh`).
- **Git**: branch + PR, never push to `main`, never bypass branch protection or
  required checks. Don't add AI co-author trailers to commits.

## Where to look

| Need | Tracked source |
|------|----------------|
| Contributor workflow, hooks, PR rules | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Behavioral contracts (SSOT) | [specs/](specs/) + [specter.yaml](specter.yaml) |
| API contract | [api/openapi.yaml](api/openapi.yaml) |
| Operator guides & runbooks | [docs/guides/](docs/guides/), [docs/runbooks/](docs/runbooks/) |
| Release history | [CHANGELOG.md](CHANGELOG.md) |
| Live repo facts (counts, versions) | run `scripts/repo-facts.sh` |
