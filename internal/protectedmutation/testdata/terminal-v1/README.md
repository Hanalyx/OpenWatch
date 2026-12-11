# Version 1 terminal documents

These are the stored input and decision documents (`mutation_receipts.input_bytes`
and `decision_bytes`) that the version 1 recorder wrote. They are not
hand-written: `TestCaptureTerminalV1` (internal/worker, tag
`openwatch_adapter_fixture`, `OW_CAPTURE_TERMINAL_V1=1`) ran two real terminals
through the protected worker at commit 7fe8777d and saved their bytes:

- `completed-apply`: an apply that completed;
- `not-started-apply`: an apply refused before entry (unreviewed variables).

Do not edit or recapture them. The version 2 reader must decode them unchanged.
