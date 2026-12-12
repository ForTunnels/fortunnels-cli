# Reviewing the client

The [license](LICENSE) permits source inspection and compiling the client for
use with ForTunnels. Contact <support@fortunnels.ru> for permission to modify
or redistribute the source.

## Build and test

Use the Go toolchain specified in [go.mod](go.mod). From the repository root,
run the following commands.

```sh
go build -o fortunnels ./cmd/client
go test ./...
```

On macOS or Linux, `make check` also runs vet, formatting checks, both lint
profiles, and govulncheck. The first run installs the pinned Go tools and
requires internet access. The vulnerability check uses the Go vulnerability
database.

## Reporting issues

Include the CLI version, operating system, and steps to reproduce the issue.
For vulnerabilities, follow the private reporting process in [SECURITY.md](SECURITY.md).
