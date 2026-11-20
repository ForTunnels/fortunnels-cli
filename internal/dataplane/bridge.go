// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fortunnels/client/internal/config"
	sec "github.com/fortunnels/client/internal/security"
	"github.com/fortunnels/client/shared/streamcrypto"
)

// SafeClose closes the given io.Closer and logs any error.
// This is suitable for cleanup operations where we don't want to fail the main operation.
func SafeClose(c io.Closer) {
	if c != nil {
		if err := c.Close(); err != nil {
			log.Printf("error closing resource: %v", err)
		}
	}
}

// WrapClientStream wraps the stream with stream encryption v2 when encryption
// is enabled. setup holds the stream's plaintext setup lines without newlines
// (the preface and, on a server-opened TCP stream, the setup ack); their
// streamcrypto.Transcript is bound into every frame, as the server does.
func WrapClientStream(s io.ReadWriteCloser, tunnelID string, enc config.EncryptionSettings, setup []string) (io.ReadWriteCloser, error) {
	if !enc.Enabled {
		return s, nil
	}
	mgr := sec.NewClientPSK([]byte(enc.PSK))
	wrapped, err := mgr.Wrap(s, tunnelID, streamcrypto.Transcript(setup...))
	if err != nil {
		return nil, fmt.Errorf("wrap client stream: %w", err)
	}
	return wrapped, nil
}

var wrapClientStream = WrapClientStream

var errDestinationNotAllowed = errors.New("stream destination is not the configured target")

// incomingPolicy is what a client enforces on streams the server opens: where
// they may connect and whether their payload carries the PSK layer.
type incomingPolicy struct {
	reporter BackendStateReporter
	tunnelID string
	// target is the backend this client was started for. The server names the
	// destination of every stream, so the client dials only this exact
	// host:port, or one of extraPorts on the same host. An empty target
	// accepts no destination.
	target string
	// extraPorts are the other ports of the target host the user allowed with
	// --allow-ports, e.g. for webhook gateway local-port destinations.
	extraPorts []int
	enc        config.EncryptionSettings
	// prefaceTimeout overrides defaultPrefaceTimeout when positive.
	prefaceTimeout time.Duration
}

func (p *incomingPolicy) prefaceWait() time.Duration {
	if p.prefaceTimeout > 0 {
		return p.prefaceTimeout
	}
	return defaultPrefaceTimeout
}

// resolveDestination checks a server-named stream destination against the
// policy and returns the address to dial. The address is built from the
// configured target host and the validated port, so a server-supplied spelling
// of the host (letter case, another form of the same IP) is never dialed or
// printed.
func resolveDestination(p *incomingPolicy, dst string) (string, error) {
	addr, ok := destinationAllowed(p.target, dst, p.extraPorts)
	if !ok {
		return "", fmt.Errorf("%w: %q", errDestinationNotAllowed, dst)
	}
	return addr, nil
}

// destinationAllowed reports whether dst names the configured target, or
// another allowed port on the target host, and returns the canonical address to
// dial. Both addresses need a decimal port in 1-65535. Different loopback
// addresses or names are different hosts: a service on 127.0.0.1:6379 is not
// reachable through a tunnel to localhost:3000.
func destinationAllowed(target, dst string, extraPorts []int) (string, bool) {
	wantHost, wantPort, ok := splitDestination(target)
	if !ok {
		return "", false
	}
	gotHost, gotPort, ok := splitDestination(dst)
	if !ok || !sameDestinationHost(wantHost, gotHost) {
		return "", false
	}
	if gotPort != wantPort && !slices.Contains(extraPorts, gotPort) {
		return "", false
	}
	return net.JoinHostPort(wantHost, strconv.Itoa(gotPort)), true
}

// splitDestination splits host:port and accepts only a canonical decimal port
// in 1-65535, so a port carrying text such as "80\nFORGED" is rejected.
func splitDestination(addr string) (host string, port int, ok bool) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "", 0, false
	}
	port, err = strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return "", 0, false
	}
	return host, port, true
}

// sameDestinationHost compares hosts by ASCII case-insensitive name or by IP
// address value. Non-ASCII names must match exactly, since Unicode case
// folding maps some letters onto ASCII ones.
func sameDestinationHost(want, got string) bool {
	if want == got {
		return true
	}
	if isASCII(want) && isASCII(got) && strings.EqualFold(want, got) {
		return true
	}
	wantIP, errWant := netip.ParseAddr(want)
	gotIP, errGot := netip.ParseAddr(got)
	return errWant == nil && errGot == nil && wantIP == gotIP
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// setupAck is the ack of a server-opened TCP stream whose backend is connected.
const setupAck = `{"ok":true}`

// newSetupAck returns the setup ack line without its newline. An encrypted
// stream's ack adds a random client nonce, so the stream's transcript holds
// randomness from both sides.
func newSetupAck(enc config.EncryptionSettings) (string, error) {
	if !enc.Enabled {
		return setupAck, nil
	}
	cid, err := streamcrypto.NewRandomField()
	if err != nil {
		return "", fmt.Errorf("setup ack nonce: %w", err)
	}
	line, err := json.Marshal(map[string]any{streamcrypto.ClientNonceField: cid, "ok": true})
	if err != nil {
		return "", fmt.Errorf("setup ack: %w", err)
	}
	return string(line), nil
}

// setupStream is a server-opened stream after its setup: the raw stream, the
// reader holding any bytes buffered behind the setup lines, and those lines.
type setupStream struct {
	raw   io.ReadWriteCloser
	rd    *bufio.Reader
	lines []string
}

// splitConn joins the read half of a buffered stream with its write half.
type splitConn struct {
	io.Reader
	io.Writer
	io.Closer
}

// securedStream is a PSK-encrypted payload stream that keeps the raw stream's
// read deadline and half-close, which the bridge relies on to end a stream whose
// peer went silent after the backend finished.
type securedStream struct {
	io.ReadWriteCloser
	raw io.ReadWriteCloser
}

func (s *securedStream) SetReadDeadline(t time.Time) error {
	if d, ok := s.raw.(readDeadlineSetter); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// CloseWrite ends the write side only, so the server still sees the backend's
// EOF as a clean frame boundary while its own data can keep arriving.
func (s *securedStream) CloseWrite() error {
	if cw, ok := s.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return s.Close()
}

// secureStream wraps the payload that follows the preface and setup ack. Reads
// go through the stream's reader so bytes already buffered behind the preface
// are decrypted too.
func (p *incomingPolicy) secureStream(in setupStream) (*securedStream, error) {
	secured, err := wrapClientStream(splitConn{Reader: in.rd, Writer: in.raw, Closer: in.raw}, p.tunnelID, p.enc, in.lines)
	if err != nil {
		return nil, err
	}
	return &securedStream{ReadWriteCloser: secured, raw: in.raw}, nil
}
