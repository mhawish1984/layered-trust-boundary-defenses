# logs/

Raw run logs, one per stage: `<stage>.log`, ending with `STAGE_OK` or `STAGE_FAILED: <reason>`. Never edited by hand.
Long-running loops keep a file-based stop switch here (e.g. `<stage>_STOP`) and servers record their PID in `<name>.pid`.
