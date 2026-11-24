// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	sec "github.com/fortunnels/client/internal/security"
)

func TestDestinationAllowed(t *testing.T) {
	tests := []struct {
		name, target, dst string
		extra             []int
		want              string
	}{
		{name: "exact target", target: "localhost:3000", dst: "localhost:3000", want: "localhost:3000"},
		{name: "ASCII case of the host", target: "localhost:3000", dst: "LOCALHOST:3000", want: "localhost:3000"},
		{name: "same IPv6 address in another form", target: "[::1]:3000", dst: "[0:0::1]:3000", want: "[::1]:3000"},
		{name: "allowed extra port dials the target host", target: "10.0.0.5:80", dst: "10.0.0.5:81", extra: []int{81}, want: "10.0.0.5:81"},
		{name: "empty target denies", target: "", dst: "anything.example:1"},
		{name: "other loopback service", target: "localhost:3000", dst: "127.0.0.1:6379"},
		{name: "other loopback address and port", target: "localhost:3000", dst: "[::1]:22"},
		{name: "other port on the target host", target: "localhost:3000", dst: "localhost:9229"},
		{name: "another loopback name for the same port", target: "localhost:3000", dst: "127.0.0.1:3000"},
		{name: "port not in the allowlist", target: "10.0.0.5:80", dst: "10.0.0.5:82", extra: []int{81}},
		{name: "extra port on another host", target: "10.0.0.5:80", dst: "10.0.0.6:81", extra: []int{81}},
		{name: "other host", target: "localhost:3000", dst: "evil.example:3000"},
		{name: "forged output line in the port", target: "localhost:80", dst: "localhost:80\nFORGED LINE"},
		{name: "port with a sign", target: "localhost:80", dst: "localhost:+80"},
		{name: "port with a leading zero", target: "localhost:80", dst: "localhost:080"},
		{name: "port out of range", target: "localhost:80", dst: "localhost:65536"},
		{name: "Unicode case folding onto ASCII", target: "localhost:80", dst: "localho\u017ft:80"},
		{name: "not host:port", target: "10.0.0.5:80", dst: "not-a-host-port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := destinationAllowed(tt.target, tt.dst, tt.extra)

			assert.Equal(t, tt.want != "", ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestServeIncomingStream_RejectsDestinationOutsideTarget(t *testing.T) {
	connected := make(chan struct{}, 1)
	addr, cleanup := createTestTCPServer(t, func(c net.Conn) {
		connected <- struct{}{}
		c.Close()
	})
	defer cleanup()
	stream := &mockTCPReadWriteCloser{readData: []byte(`{"dst": "` + addr + `", "proto": "tcp"}` + "\n")}

	err := serveIncomingStream(stream, &incomingPolicy{target: "10.0.0.5:80"})

	require.ErrorIs(t, err, errDestinationNotAllowed)
	assert.Contains(t, string(stream.writeData), `"ok":false`)
	select {
	case <-connected:
		t.Fatal("client dialed a destination outside the configured target")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestServeIncomingStream_AllowsListedPortOnTargetHost(t *testing.T) {
	addr, cleanup := createTestTCPServer(t, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Write([]byte("pong"))
	})
	defer cleanup()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	listed, err := strconv.Atoi(port)
	require.NoError(t, err)
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()
	errCh := make(chan error, 1)
	policy := &incomingPolicy{target: "127.0.0.1:9", extraPorts: []int{listed}}
	go func() { errCh <- serveIncomingStream(clientSide, policy) }()

	_, err = serverSide.Write([]byte(`{"dst": "` + addr + `", "proto": "tcp"}` + "\n"))
	require.NoError(t, err)
	rd := bufio.NewReader(serverSide)
	ack, err := rd.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, ack, `"ok":true`)
	require.NoError(t, serverSide.SetReadDeadline(time.Now().Add(2*time.Second)))
	body, err := io.ReadAll(rd)

	require.NoError(t, err)
	assert.Equal(t, "pong", string(body))
	require.NoError(t, <-errCh)
}

func TestReadStreamPreface_RejectsOversizedLine(t *testing.T) {
	rd := bufio.NewReader(strings.NewReader(strings.Repeat("a", maxPrefaceBytes*3)))

	_, err := readStreamPreface(rd)

	require.ErrorIs(t, err, errPrefaceTooLong)
}

func TestServeIncomingStream_PrefaceTimesOut(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveIncomingStream(clientSide, &incomingPolicy{prefaceTimeout: 50 * time.Millisecond})
	}()

	select {
	case err := <-errCh:
		require.Error(t, err)
		assert.True(t, errors.Is(err, errPrefaceTimeout) || isTimeoutError(err), "got %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("silent server held the stream past the preface timeout")
	}
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestServeIncomingStream_EncryptsPayloadAfterSetupAck(t *testing.T) {
	const psk = "0123456789abcdef0123456789abcdef"
	enc := config.EncryptionSettings{Enabled: true, PSK: psk}
	received := make(chan string, 1)
	addr, cleanup := createTestTCPServer(t, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
		received <- string(buf)
		_, _ = c.Write([]byte("pong"))
	})
	defer cleanup()
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveIncomingStream(clientSide, &incomingPolicy{tunnelID: "t-1", target: addr, enc: enc})
	}()

	// The preface and the setup ack stay plaintext; the payload is encrypted
	// and bound to both lines.
	preface := testV2Preface(addr)
	_, err := serverSide.Write([]byte(preface + "\n"))
	require.NoError(t, err)
	rd := bufio.NewReader(serverSide)
	ack, err := rd.ReadString('\n')
	require.NoError(t, err)
	var ackFields map[string]any
	require.NoError(t, json.Unmarshal([]byte(ack), &ackFields))
	require.Equal(t, true, ackFields["ok"])
	require.Len(t, ackFields[sec.StreamFieldSalt], 32, "an encrypted stream's ack carries a client nonce")
	peer := newV2ServerPeer(t, splitConn{Reader: rd, Writer: serverSide}, psk, "t-1", preface, strings.TrimSpace(ack))
	_, err = peer.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, serverSide.SetReadDeadline(time.Now().Add(2*time.Second)))
	reply := make([]byte, 4)
	_, err = io.ReadFull(peer, reply)

	require.NoError(t, err)
	assert.Equal(t, "pong", string(reply))
	assert.Equal(t, "ping", <-received)
	_ = serverSide.Close()
	<-errCh
}

func TestServeIncomingStream_EncryptedStreamKeepsHalfClose(t *testing.T) {
	previous := halfCloseIdleTimeout
	halfCloseIdleTimeout = 400 * time.Millisecond
	t.Cleanup(func() { halfCloseIdleTimeout = previous })
	const psk = "0123456789abcdef0123456789abcdef"
	enc := config.EncryptionSettings{Enabled: true, PSK: psk}
	addr, cleanup := createTestTCPServer(t, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Write([]byte("bye"))
	})
	defer cleanup()
	// TCP connections, like smux streams, support CloseWrite and read deadlines.
	clientSide, serverSide := tcpBridgeTestPair(t)
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveIncomingStream(clientSide, &incomingPolicy{tunnelID: "t-1", target: addr, enc: enc})
	}()
	preface := `{"dst": "` + addr + `", "proto": "tcp"}`
	_, err := serverSide.Write([]byte(preface + "\n"))
	require.NoError(t, err)
	rd := bufio.NewReader(serverSide)
	ack, err := rd.ReadString('\n')
	require.NoError(t, err)
	peer := newV2ServerPeer(t, splitConn{Reader: rd, Writer: serverSide}, psk, "t-1", preface, strings.TrimSpace(ack))
	reply := make([]byte, 3)
	_, err = io.ReadFull(peer, reply)
	require.NoError(t, err)
	require.NoError(t, serverSide.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "backend EOF must reach the server as a half-close")

	// Half-closed, not closed: the stream outlives backend EOF until the idle
	// timeout ends it, because the server keeps its write side open and silent.
	select {
	case <-errCh:
		t.Fatal("stream was fully closed on backend EOF instead of half-closed")
	case <-time.After(150 * time.Millisecond):
	}
	select {
	case <-errCh:
	case <-time.After(3 * time.Second):
		t.Fatal("encrypted stream ignored the half-close idle timeout")
	}
}

func TestServeIncomingUDPStream_RejectsDestinationOutsideTarget(t *testing.T) {
	stream := &mockTCPReadWriteCloser{readData: []byte(`{"dst": "10.255.255.1:9", "proto": "udp"}` + "\n")}

	err := serveIncomingUDPStream(stream, &incomingPolicy{target: "127.0.0.1:9"})

	require.ErrorIs(t, err, errDestinationNotAllowed)
}

var errNegotiationCaptured = errors.New("negotiation captured")

func exerciseIncomingNegotiation(t *testing.T, line string, enc config.EncryptionSettings) (*sec.ClientStreamNegotiation, string) {
	t.Helper()
	oldDial, oldWrap := dialBackend, wrapClientStream
	t.Cleanup(func() { dialBackend = oldDial; wrapClientStream = oldWrap })
	backend, peer := net.Pipe()
	require.NoError(t, peer.Close())
	var n *sec.ClientStreamNegotiation
	var dials int
	dialBackend = func(string, string) (net.Conn, error) { dials++; return backend, nil }
	wrapClientStream = func(_ io.ReadWriteCloser, _ string, _ config.EncryptionSettings, got *sec.ClientStreamNegotiation) (io.ReadWriteCloser, error) {
		n = got
		return nil, errNegotiationCaptured
	}
	stream := &mockTCPReadWriteCloser{readData: []byte("  " + line + " \n")}
	err := serveIncomingStream(stream, &incomingPolicy{target: "127.0.0.1:8000", enc: enc})
	if enc.Enabled {
		require.ErrorIs(t, err, errNegotiationCaptured)
	} else {
		require.NoError(t, err)
	}
	require.Equal(t, 1, dials)
	return n, string(stream.writeData)
}

func TestServeIncomingStream_AcceptsV2Offer(t *testing.T) {
	line := testV2Preface("127.0.0.1:8000")
	n, ack := exerciseIncomingNegotiation(t, line, config.EncryptionSettings{Enabled: true})
	require.True(t, n.V2)
	require.Equal(t, []byte(line), n.Transcript)
	require.Equal(t, "000102030405060708090a0b0c0d0e0f", sec.EncodeStreamSalt(n.ServerSalt))
	var fields map[string]any
	require.NoError(t, json.Unmarshal([]byte(ack), &fields))
	require.Equal(t, sec.StreamVersionV2, fields[sec.StreamFieldVersion])
	require.Equal(t, sec.EncodeStreamSalt(n.ClientSalt), fields[sec.StreamFieldSalt])
}

func TestServeIncomingStream_NoOfferSelectsGuardedLegacy(t *testing.T) {
	n, ack := exerciseIncomingNegotiation(t, `{"dst":"127.0.0.1:8000","proto":"tcp","psk":true,"psk_salt":42}`, config.EncryptionSettings{Enabled: true})
	require.NotNil(t, n)
	require.False(t, n.V2)
	require.Equal(t, setupAck+"\n", ack)
}

func TestServeIncomingStream_OfferIgnoredWithoutEncrypt(t *testing.T) {
	line := `{"dst":"127.0.0.1:8000","proto":"tcp","psk":"v2","psk_salt":42}`
	n, ack := exerciseIncomingNegotiation(t, line, config.EncryptionSettings{})
	require.Nil(t, n)
	require.Equal(t, setupAck+"\n", ack)
}

func assertIncomingSetupRefused(t *testing.T, line string, enc config.EncryptionSettings) error {
	t.Helper()
	old := dialBackend
	t.Cleanup(func() { dialBackend = old })
	dialBackend = func(string, string) (net.Conn, error) {
		t.Fatal("backend dialed before negotiation rejection")
		return nil, errNegotiationCaptured
	}
	stream := &mockTCPReadWriteCloser{readData: []byte(line + "\n")}
	err := serveIncomingStream(stream, &incomingPolicy{target: "127.0.0.1:8000", enc: enc})
	require.Error(t, err)
	require.True(t, stream.closed)
	require.Contains(t, string(stream.writeData), `"ok":false`)
	return err
}

func TestServeIncomingStream_MalformedOfferSaltIsRefused(t *testing.T) {
	for _, line := range []string{
		`{"dst":"127.0.0.1:8000","proto":"tcp","psk":"v2"}`,
		`{"dst":"127.0.0.1:8000","proto":"tcp","psk":"v2","psk_salt":42}`,
		`{"dst":"127.0.0.1:8000","proto":"tcp","psk":"v2","psk_salt":"bad"}`,
	} {
		err := assertIncomingSetupRefused(t, line, config.EncryptionSettings{Enabled: true})
		require.ErrorContains(t, err, "malformed stream salt")
	}
}

func TestServeIncomingStream_RequireV2RefusesLegacyServer(t *testing.T) {
	line := `{"dst":"127.0.0.1:8000","proto":"tcp","psk_salt":42}`
	err := assertIncomingSetupRefused(t, line, config.EncryptionSettings{Enabled: true, RequireV2: true})
	require.ErrorIs(t, err, errStreamV2Required)
}

func TestReadStreamPreface_RejectsNonStringRoutingFields(t *testing.T) {
	for _, line := range []string{`{"dst":42,"proto":"tcp"}`, `{"dst":"127.0.0.1:8000","proto":42}`} {
		_, err := readStreamPreface(bufio.NewReader(strings.NewReader(line + "\n")))
		var typeErr *json.UnmarshalTypeError
		require.ErrorAs(t, err, &typeErr)
	}
}

func TestServeIncomingUDPStream_PassesNoNegotiation(t *testing.T) {
	old := wrapClientStream
	t.Cleanup(func() { wrapClientStream = old })
	called := false
	wrapClientStream = func(_ io.ReadWriteCloser, _ string, _ config.EncryptionSettings, n *sec.ClientStreamNegotiation) (io.ReadWriteCloser, error) {
		called = true
		require.Nil(t, n)
		return nil, errNegotiationCaptured
	}
	stream := &mockTCPReadWriteCloser{readData: []byte("{\"dst\":\"127.0.0.1:8000\",\"proto\":\"udp\"}\n")}
	err := serveIncomingUDPStream(stream, &incomingPolicy{target: "127.0.0.1:8000"})
	require.ErrorIs(t, err, errNegotiationCaptured)
	require.True(t, called)
}
