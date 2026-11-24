module github.com/fortunnels/client

go 1.26.0

toolchain go1.26.11

require (
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	github.com/pion/dtls/v3 v3.1.5
	github.com/quic-go/quic-go v0.60.0
	github.com/stretchr/testify v1.12.1
	github.com/xtaci/smux v1.5.57
	go.uber.org/goleak v1.3.0
	golang.org/x/crypto v0.56.0
	gopkg.in/yaml.v3 v3.0.1
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect

require (
	github.com/kr/text v0.2.0 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v4 v4.0.2 // indirect
	github.com/rogpeppe/go-internal v1.14.1 // indirect
	golang.org/x/net v0.57.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/term v0.45.0
)
