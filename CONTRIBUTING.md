# Contributing

Viaduct is security software. Small changes can break trust. Follow these
rules.

## Ground rules

- Never commit keys, tokens, passwords, real IPs or captured traffic. Use
  temporary test material only.
- Keep claims measurable. Do not update docs to say a feature works until a
  test or recorded evidence shows it.
- One focused change per pull request. Explain the threat or user problem,
  the change, and how you tested it.
- Run `gofmt`, `go vet ./...`, `go build ./...` and `go test ./...` before
  opening a pull request. Add a focused test for changed logic.
- New behavior that touches auth, crypto, config or state needs a test and a
  note in `docs/architecture.md` or a new ADR under `docs/adr/`.
- Do not add a new dependency without a clear reason. Prefer the standard
  library.

## Local development

```sh
go build ./...
go test ./...
go test -race ./...
```

Cross-compile checks run in CI for `linux/amd64`, `linux/arm64`,
`android/arm64` and `windows/amd64`.

## Security changes

Read [`SECURITY.md`](SECURITY.md) and [`docs/threat-model.md`](docs/threat-model.md)
first. Update the threat register when a mitigation or residual risk changes.
Report vulnerabilities privately; see `SECURITY.md`.

## Decision records

Architecture decisions live in `docs/adr/`. Copy the last ADR, increment the
number, and state context, decision, consequences and status.

## Commit messages

Short imperative subject, then a body that says why. Example:

```
relay: limit failed auth attempts per IP

Stop online token guessing from blocking honest reconnects.
```
