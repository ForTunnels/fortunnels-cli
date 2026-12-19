// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"

	sec "github.com/fortunnels/client/internal/security"
	"github.com/fortunnels/client/internal/tunnelerr"
	"github.com/fortunnels/client/shared/wsconn"
)

func TestStartDataPlaneUDPContext_WrapFailureIsPermanent(t *testing.T) {
	var websocketConnections atomic.Int32
	upgraded := make(chan struct{}, 2)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, http.Header{headerDataPlaneFeatures: {dataPlaneFeatureUDPFlowV1}})
		if err != nil {
			return
		}
		websocketConnections.Add(1)
		upgraded <- struct{}{}
		defer conn.Close()

		session, err := smux.Server(wsconn.NewWSConn(conn), smux.DefaultConfig())
		if err != nil {
			return
		}
		defer session.Close()
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			go func(stream io.ReadWriteCloser) {
				_, _ = io.Copy(io.Discard, stream)
				_ = stream.Close()
			}(stream)
		}
	}))
	defer server.Close()

	wrapFailure := errors.New("nonce source failed")
	originalWrapper := wrapClientStream
	var wrapperCalls atomic.Int32
	wrapClientStream = func(io.ReadWriteCloser, string, EncryptionSettings, *sec.ClientStreamNegotiation) (io.ReadWriteCloser, error) {
		wrapperCalls.Add(1)
		return nil, wrapFailure
	}
	t.Cleanup(func() { wrapClientStream = originalWrapper })

	runtime := RuntimeSettings{
		PingInterval:          30 * time.Second,
		PingTimeout:           5 * time.Second,
		SmuxKeepAliveInterval: 30 * time.Second,
		SmuxKeepAliveTimeout:  90 * time.Second,
	}
	encryption := EncryptionSettings{Enabled: true, PSK: "test-secret"}
	listenAddr := "127.0.0.1:0"

	err := StartDataPlaneUDPContext(t.Context(), &UDPStartConfig{
		ServerURL: server.URL, TunnelID: "t1", Dst: "127.0.0.1:53", ListenAddr: listenAddr,
		Runtime: runtime, Encryption: encryption, DPAuthToken: "auth",
	})
	var permanent permanentError
	require.ErrorAs(t, err, &permanent)
	require.ErrorIs(t, err, wrapFailure)
	select {
	case <-upgraded:
	case <-time.After(time.Second):
		t.Fatal("UDP startup did not establish its WebSocket session")
	}
	require.EqualValues(t, 1, websocketConnections.Load())

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	strategy := NewStrategy("ws", server.URL, "t1", "auth", "127.0.0.1:53", listenAddr, runtime, encryption, time.Hour, time.Hour)
	err = strategy.RunContext(ctx)
	require.ErrorAs(t, err, &permanent)
	require.ErrorIs(t, err, wrapFailure)
	select {
	case <-upgraded:
	case <-time.After(time.Second):
		t.Fatal("WebSocket strategy did not establish its session")
	}
	require.EqualValues(t, 2, websocketConnections.Load())
	require.EqualValues(t, 2, wrapperCalls.Load())
}

type trackedUDPStream struct {
	net.Conn
	closed atomic.Bool
}

func (s *trackedUDPStream) Close() error {
	s.closed.Store(true)
	return s.Conn.Close()
}

func TestBridgeUDPStreamAndBackend_BackendReadErrorClosesStream(t *testing.T) {
	reserved, err := listenTestUDP()
	require.NoError(t, err)
	addr := reserved.LocalAddr().(*net.UDPAddr)
	require.NoError(t, reserved.Close())
	backend, err := net.DialUDP("udp", nil, addr)
	require.NoError(t, err)
	defer backend.Close()
	streamConn, peer := net.Pipe()
	stream := &trackedUDPStream{Conn: streamConn}
	defer stream.Close()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(2*time.Second)))
	reported := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- bridgeUDPStreamAndBackend(stream, backend, addr.String(), func(dst string, err error) {
			if dst == addr.String() {
				reported <- err
			}
		})
	}()
	require.NoError(t, writeUDPPacket(peer, []byte("trigger ICMP")))
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("backend read failure left stream blocked")
	}
	require.True(t, stream.closed.Load())
	select {
	case err := <-reported:
		require.Error(t, err)
	default:
		t.Fatal("backend failure was not reported")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteUDPPacket(t *testing.T) {
	for _, tt := range []struct {
		name    string
		payload []byte
	}{
		{"small packet", []byte("hello")},
		{"empty packet", []byte{}},
		{"max UDP payload", make([]byte, 65507)},
		{"max frame length", make([]byte, 65535)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, writeUDPPacket(&out, tt.payload))
			require.Len(t, out.Bytes(), 2+len(tt.payload))
			require.Equal(t, len(tt.payload), int(binary.BigEndian.Uint16(out.Bytes())))
			require.Equal(t, tt.payload, out.Bytes()[2:])
		})
	}
}

func TestWriteUDPPacket_WriteError(t *testing.T) {
	require.ErrorIs(t, writeUDPPacket(failingWriter{}, []byte("test")), io.ErrClosedPipe)
	var out bytes.Buffer
	require.Error(t, writeUDPPacket(&out, make([]byte, 65536)))
	require.Zero(t, out.Len(), "an overflowing frame must not write a truncated length")
}

func TestReadUDPPacket(t *testing.T) {
	for _, tt := range []struct {
		name    string
		payload []byte
	}{
		{"single byte", []byte{0x42}},
		{"small packet", []byte("hello")},
		{"large packet", bytes.Repeat([]byte{0xab}, 1000)},
		{"max UDP payload", bytes.Repeat([]byte{0xcd}, 65507)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(tt.payload)))
			got, err := readUDPPacket(bytes.NewReader(append(frame, tt.payload...)))
			require.NoError(t, err)
			require.Equal(t, tt.payload, got)
		})
	}
}

func TestReadUDPPacket_InvalidSize(t *testing.T) {
	for _, tt := range []struct {
		name    string
		frame   []byte
		wantErr error
		benign  bool
	}{
		{"zero length", []byte{0, 0}, errInvalidUDPFrame, false},
		{"one byte over max UDP payload", binary.BigEndian.AppendUint16(nil, 65508), errInvalidUDPFrame, false},
		{"max frame length", []byte{0xff, 0xff}, errInvalidUDPFrame, false},
		{"EOF", nil, io.EOF, true},
		{"incomplete header", []byte{0}, io.ErrUnexpectedEOF, true},
		{"incomplete payload", []byte{0, 5, 1, 2}, io.ErrUnexpectedEOF, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readUDPPacket(bytes.NewReader(tt.frame))
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.benign, tunnelerr.IsBenignCopyError(err))
		})
	}
}

func TestSendUDPStreamPreface(t *testing.T) {
	for _, tt := range []struct{ name, dst, tunnelID string }{
		{"valid preface", "127.0.0.1:8080", "tunnel-123"},
		{"empty dst", "", "tunnel-123"},
		{"empty tunnel ID", "127.0.0.1:8080", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			line, err := sendUDPStreamPreface(&out, reverseUDPPreface{dst: tt.dst, tunnelID: tt.tunnelID})
			require.NoError(t, err)
			require.Equal(t, line+"\n", out.String())
			var fields map[string]string
			require.NoError(t, json.Unmarshal([]byte(line), &fields))
			require.Equal(t, map[string]string{"dst": tt.dst, "proto": "udp", "tunnel_id": tt.tunnelID}, fields)
		})
	}
}

func TestSendUDPStreamPreface_WriteError(t *testing.T) {
	_, err := sendUDPStreamPreface(failingWriter{}, reverseUDPPreface{dst: "127.0.0.1:8080", tunnelID: "tunnel-123"})
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

func startUDPEchoBackend(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	require.NoError(t, err)
	c, err := net.ListenUDP("udp", udpAddr)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		buf := make([]byte, udpMaxPacketSize)
		for {
			select {
			case <-done:
				return
			default:
			}
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, src, readErr := c.ReadFromUDP(buf)
			if readErr != nil {
				continue
			}
			_, _ = c.WriteToUDP(buf[:n], src)
		}
	}()
	return c.LocalAddr().String(), func() {
		close(done)
		_ = c.Close()
	}
}

func TestServeIncomingUDPStream_RoundTrip(t *testing.T) {
	echoAddr, cleanup := startUDPEchoBackend(t)
	defer cleanup()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveIncomingUDPStream(serverConn, &incomingPolicy{target: echoAddr})
	}()

	preface := []byte(`{"dst":"` + echoAddr + `","proto":"udp"}` + "\n")
	_, err := clientConn.Write(preface)
	require.NoError(t, err)

	payload := []byte("ping-udp")
	require.NoError(t, writeUDPPacket(clientConn, payload))

	resp, err := readUDPPacket(clientConn)
	require.NoError(t, err)
	require.Equal(t, payload, resp)

	_ = clientConn.Close()
	<-errCh
}

func TestServeIncomingUDPStream_NonUDPPreface(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	go func() {
		_, _ = clientConn.Write([]byte(`{"dst":"127.0.0.1:1","proto":"tcp"}` + "\n"))
		_ = clientConn.Close()
	}()
	err := serveIncomingUDPStream(serverConn, &incomingPolicy{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "expected udp preface")
}
