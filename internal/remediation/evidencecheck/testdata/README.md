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
