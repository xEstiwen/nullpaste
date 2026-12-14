# Contributing

Issues and pull requests are welcome.

## Setup

    go test ./...
    node --test web/
    go run ./cmd/nullpaste

## Before opening a PR

- `gofmt`, `go vet ./...` and `golangci-lint run` are clean
- `go test -race ./...` passes (needs cgo)
- `node --test web/` passes if you touched `web/static/app.js`
- behaviour changes come with a test
- one concern per PR, with a message that says why, not only what

Security issues: see [SECURITY.md](SECURITY.md), please don't open a public issue.
