# Agent Instructions (`ckodex-dagger-platform`)

Follow `CONTRIBUTING.md`: do not edit frozen files under `specs/` without explicit approval and a matching `specs/formal/manifest.sha384.json` update.

## Rules

- R-readme-01: Do not edit `README.md`, `readme.lock.json` or the badge files. Edit `readme.yaml`, then run `readme run`.
- R-readme-02: If `readme.yaml` does not exist, run `readme init <cli|service|library|spec>` and fill it in. Do not write a README by hand.
- R-readme-03: Every quality you want to state goes in `claims` with a command that can fail. If you have no such command, put the gap in `limits` or say nothing.
- R-readme-04: When a command fails, fix the code or remove the statement. Do not loosen `see`, `count` or the command to make it pass.
- R-readme-05: Put anything longer than the schema allows in `docs/` and link it. Run `readme audit <file>` on it.
- R-readme-06 (manual): Before you finish, read each claim next to its command. Rewrite any claim that says more than the command checks.

## Verification

```sh
readme check   # after an edit, takes milliseconds
readme run     # before a commit, executes every command
```

Report the last lines `readme run` printed, including failures.
