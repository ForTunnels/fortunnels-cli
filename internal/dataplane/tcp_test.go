// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadStreamPrefaceDestination(t *testing.T) {
	for _, tt := range []struct {
		name, preface, want string
		wantErr             bool
	}{
		{"valid preface", `{"dst":"127.0.0.1:8080","proto":"tcp"}` + "\n", "127.0.0.1:8080", false},
		{"whitespace", `  {"dst":"localhost:80","proto":"tcp"}  ` + "\n", "localhost:80", false},
		{"extra field", `{"dst":"localhost:80","proto":"tcp","extra":"field"}` + "\n", "localhost:80", false},
		{"missing dst", `{"proto":"tcp"}` + "\n", "", false},
		{"empty dst", `{"dst":"","proto":"tcp"}` + "\n", "", false},
		{"missing newline", `{"dst":"localhost:80","proto":"tcp"}`, "", true},
		{"invalid JSON", `{"dst":invalid}` + "\n", "", true},
		{"EOF", "", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pre, err := readStreamPreface(bufio.NewReader(strings.NewReader(tt.preface)))
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.want, pre.dst)
		})
	}
}

func TestServeIncomingStream_InvalidPreface(t *testing.T) {
	stream := &mockReadWriteCloser{
		readData: []byte("invalid\n"),
	}
	err := serveIncomingStream(stream, &incomingPolicy{})
	require.Error(t, err, "serveIncomingStream() with invalid preface should return error")
	if !stream.closed {
		t.Error("serveIncomingStream() should close stream on error")
	}
}

func TestServeIncomingStream_EmptyDestination(t *testing.T) {
	preface := `{"dst": "", "proto": "tcp"}` + "\n"
	stream := &mockReadWriteCloser{
		readData: []byte(preface),
	}
	err := serveIncomingStream(stream, &incomingPolicy{})
	require.Error(t, err, "serveIncomingStream() with empty dst should return explicit error")
	require.Contains(t, err.Error(), "dst", "error message should mention dst")
}

func TestServeIncomingStream_DialFailureWritesSetupError(t *testing.T) {
	require.Equal(t, 5*time.Second, backendDialer.Timeout)
	for _, tt := range []struct {
		name    string
		cause   error
		timeout bool
	}{
		{"refused", errors.New("connection refused"), false},
		{"timeout", os.ErrDeadlineExceeded, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const target = "127.0.0.1:8080"
			dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: tt.cause}
			previous := dialBackend
			t.Cleanup(func() { dialBackend = previous })
			dialBackend = func(network, address string) (net.Conn, error) {
				require.Equal(t, "tcp", network)
				require.Equal(t, target, address)
				return nil, dialErr
			}
			stream := &mockReadWriteCloser{readData: []byte(`{"dst":"127.0.0.1:8080","proto":"tcp"}` + "\n")}
			var reported error
			policy := &incomingPolicy{target: target, reporter: func(dst string, err error) {
				require.Equal(t, target, dst)
				reported = err
			}}

			err := serveIncomingStream(stream, policy)
			require.ErrorIs(t, err, dialErr)
			var netErr net.Error
			require.ErrorAs(t, err, &netErr)
			require.Equal(t, tt.timeout, netErr.Timeout())
			require.ErrorIs(t, reported, dialErr)
			require.True(t, stream.closed)
			require.True(t, bytes.HasSuffix(stream.writeData, []byte("\n")))
			var reply map[string]any
			require.NoError(t, json.Unmarshal(stream.writeData, &reply))
			require.Equal(t, false, reply["ok"])
			require.Equal(t, dialErr.Error(), reply["error"])
		})
	}
}

// TestServeIncomingStream_SuccessWritesSetupAck verifies that on successful backend dial,
// the client writes a setup ack JSON before bridging traffic.
func TestServeIncomingStream_SuccessWritesSetupAck(t *testing.T) {
	serverAddr, cleanup := createTestTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	})
	defer cleanup()

	preface := `{"dst": "` + serverAddr + `", "proto": "tcp"}` + "\n"
	testData := []byte("ping\n")
	streamData := append([]byte(preface), testData...)
	stream := &mockReadWriteCloser{
		readData: streamData,
	}

	_ = serveIncomingStream(stream, &incomingPolicy{target: serverAddr})
	// Client must write setup ack before bridging so server knows connection succeeded
	written := string(stream.writeData)
	require.Contains(t, written, `"ok":true`, "should write setup ack with ok:true before bridge")
}

// createTestTCPServer starts a TCP server and returns its address and a cleanup function.
func createTestTCPServer(t *testing.T, handler func(net.Conn)) (addr string, cleanup func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "Failed to create test server: %v")
	addr = ln.Addr().String()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if handler != nil {
				handler(conn)
			} else {
				conn.Close()
			}
		}
	}()

	return addr, func() { ln.Close() }
}

func TestFlushBufferedBytes_NoBufferedData(t *testing.T) {
	rd := bufio.NewReader(strings.NewReader(""))
	var out bytes.Buffer

	err := flushBufferedBytes(rd, &out)
	require.NoError(t, err)
	assert.Equal(t, "", out.String())
}

func TestFlushBufferedBytes_ForwardsOnlyBufferedBytes(t *testing.T) {
	rd := bufio.NewReader(strings.NewReader("abcdef"))
	buf := make([]byte, 3)
	_, err := rd.Read(buf)
	require.NoError(t, err)

	var out bytes.Buffer
	err = flushBufferedBytes(rd, &out)
	require.NoError(t, err)
	assert.Equal(t, "def", out.String())

	// Reader buffer is drained and should not expose stale bytes.
	assert.Equal(t, 0, rd.Buffered())
}

func TestServeIncomingStream_HTTP10WithoutContentLength_Completes(t *testing.T) {
	serverAddr, cleanup := createTestTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nok"))
	})
	defer cleanup()

	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveIncomingStream(clientSide, &incomingPolicy{target: serverAddr})
	}()

	preface := `{"dst": "` + serverAddr + `", "proto": "tcp"}` + "\n"
	req := "GET / HTTP/1.1\r\nHost: test.local\r\n\r\n"
	_, err := serverSide.Write([]byte(preface + req))
	require.NoError(t, err)

	rd := bufio.NewReader(serverSide)
	ack, err := rd.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, ack, `"ok":true`)

	require.NoError(t, serverSide.SetReadDeadline(time.Now().Add(2*time.Second)))
	resp, err := io.ReadAll(rd)
	require.NoError(t, err, "response should terminate with EOF, not hang")
	require.Contains(t, string(resp), "HTTP/1.0 200 OK")
	require.Contains(t, string(resp), "\r\n\r\nok")

	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("serveIncomingStream did not finish")
	}
}

func tcpBridgeTestPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	defer listener.Close()
	peer, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })
	conn, err := listener.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, peer
}

type halfCloseStream struct {
	mockReadWriteCloser
	err error
}

func (s *halfCloseStream) CloseWrite() error { return s.err }

func TestCloseWriteOrCloseLogsOnlyUnexpectedFailures(t *testing.T) {
	logs := captureLogs(t)
	for _, err := range []error{nil, io.ErrClosedPipe, &net.OpError{Op: "close", Err: net.ErrClosed}} {
		stream := &halfCloseStream{err: err}
		closeWriteOrClose(stream)
		assert.False(t, stream.closed, "half-close must leave the read side open")
		assert.Empty(t, logs.String())
	}

	closeWriteOrClose(&halfCloseStream{err: io.ErrShortWrite})
	assert.Contains(t, logs.String(), "closeWriteOrClose: "+io.ErrShortWrite.Error())

	stream := &mockReadWriteCloser{}
	closeWriteOrClose(stream)
	assert.True(t, stream.closed, "streams without CloseWrite require a full close")
}

func TestBridgeStreamAndBackend_HalfCloseIdleTimeoutCompletes(t *testing.T) {
	previous := halfCloseIdleTimeout
	halfCloseIdleTimeout = 100 * time.Millisecond
	t.Cleanup(func() { halfCloseIdleTimeout = previous })
	stream, peer := tcpBridgeTestPair(t)
	backend, backendPeer := net.Pipe()
	defer backend.Close()
	defer backendPeer.Close()
	done := make(chan error, 1)
	go func() { done <- bridgeStreamAndBackend(stream, bufio.NewReader(stream), backend) }()
	require.NoError(t, backendPeer.Close())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("half-closed bridge waited indefinitely for peer")
	}
	_ = peer // peer deliberately remains open until cleanup
}

type rejectedReadDeadlineStream struct{ *net.TCPConn }

func (*rejectedReadDeadlineStream) SetReadDeadline(time.Time) error {
	return errors.New("read deadline unavailable")
}

func TestBridgeStreamAndBackend_DeadlineFailureClosesBlockedStream(t *testing.T) {
	streamConn, _ := tcpBridgeTestPair(t)
	stream := &rejectedReadDeadlineStream{TCPConn: streamConn}
	backend, backendPeer := net.Pipe()
	defer backend.Close()
	defer backendPeer.Close()
	done := make(chan error, 1)
	go func() { done <- bridgeStreamAndBackend(stream, bufio.NewReader(stream), backend) }()
	require.NoError(t, backendPeer.Close())
	select {
	case err := <-done:
		require.EqualError(t, err, "read deadline unavailable")
	case <-time.After(time.Second):
		t.Fatal("failed deadline left copy reader blocked")
	}
}

func TestBridgeStreamAndBackend_HalfClosedTransferExtendsIdleDeadline(t *testing.T) {
	previous := halfCloseIdleTimeout
	halfCloseIdleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { halfCloseIdleTimeout = previous })
	stream, peer := tcpBridgeTestPair(t)
	backend, backendPeer := tcpBridgeTestPair(t)
	done := make(chan error, 1)
	go func() { done <- bridgeStreamAndBackend(stream, bufio.NewReader(stream), backend) }()
	require.NoError(t, backendPeer.CloseWrite())
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	_, err := io.ReadAll(peer)
	require.NoError(t, err, "backend EOF should half-close response")
	start := time.Now()
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for i := 0; i < 5; i++ {
		<-ticker.C
		select {
		case err := <-done:
			t.Fatalf("active transfer cut short: %v", err)
		default:
		}
		_, err := peer.Write([]byte("x"))
		require.NoError(t, err)
		require.NoError(t, backendPeer.SetReadDeadline(time.Now().Add(time.Second)))
		var b [1]byte
		_, err = io.ReadFull(backendPeer, b[:])
		require.NoError(t, err)
		require.Equal(t, byte('x'), b[0])
	}
	require.Greater(t, time.Since(start), halfCloseIdleTimeout)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("bridge did not stop after final idle interval")
	}
}
