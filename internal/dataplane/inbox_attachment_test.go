// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"

	"github.com/fortunnels/client/internal/config"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/streamcrypto"
	"github.com/fortunnels/client/shared/wsconn"
)

const (
	inboxTestID         = "inbox-1"
	inboxTestPSK        = "0123456789abcdef0123456789abcdef"
	inboxReadyTestFrame = "{\"event\":\"tunnel_attach_ready\",\"tunnel_id\":\"inbox-1\"}\n"
)

func inboxFixtureSucceeded(t *testing.T, err error) bool {
	t.Helper()
	if err != nil {
		t.Error(err)
		return false
	}
	return true
}

func TestRecovery_RequiresMatchingReady(t *testing.T) {
	t.Run("buffered terminal event", testInboxBufferedTerminal)
	for _, tc := range []struct {
		name    string
		line    string
		message string
	}{
		{"mismatch", strings.ReplaceAll(inboxReadyTestFrame, inboxTestID, "foreign"), "invalid inbox attachment ready frame"},
		{"malformed", "{bad}\n", "invalid inbox attachment ready frame"},
		{"unexpected event", "{\"event\":\"tunnel_closed\",\"tunnel_id\":\"inbox-1\"}\n", "invalid inbox attachment ready frame"},
		{"ready with error", "{\"event\":\"tunnel_attach_ready\",\"tunnel_id\":\"inbox-1\",\"code\":\"secret\"}\n", "invalid inbox attachment ready frame"},
		{"failed", "{\"event\":\"tunnel_attach_failed\",\"tunnel_id\":\"inbox-1\",\"code\":\"address_unavailable\"}\n", "address_unavailable"},
		{"oversized", strings.Repeat("x", maxPrefaceBytes) + "\n", "stream preface too long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newInboxWSTestServer(t, "", func(_ *smux.Session, control *smux.Stream) {
				_, err := io.WriteString(control, tc.line)
				inboxFixtureSucceeded(t, err)
			})
			mgr := newInboxManagerFixture(t, server.URL, false)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			sess, err := mgr.EnsureSessionContext(ctx)
			require.Nil(t, sess)
			require.ErrorContains(t, err, tc.message)
			require.NoError(t, ctx.Err())
			require.Nil(t, mgr.sess, "invalid ready must never publish a session")
		})
	}
	t.Run("silent stream", testInboxReadyTimeout)
}

func testInboxBufferedTerminal(t *testing.T) {
	const terminal = "{\"event\":\"tunnel_closed\",\"tunnel_id\":\"inbox-1\",\"reason\":\"deleted\"}\n"
	const foreign = "{\"event\":\"tunnel_closed\",\"tunnel_id\":\"foreign\",\"reason\":\"foreign\"}\n"
	server := newInboxWSTestServer(t, "", func(_ *smux.Session, control *smux.Stream) {
		_, err := io.WriteString(control, inboxReadyTestFrame+foreign+terminal)
		inboxFixtureSucceeded(t, err)
	})
	mgr := newInboxManagerFixture(t, server.URL, false)
	events := make(chan protocolv1.LifecycleEventPayload, 1)
	mgr.SetLifecycleHandler(func(event protocolv1.LifecycleEventPayload) { events <- event })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	sess, err := mgr.EnsureSessionContext(ctx)
	require.NoError(t, err)
	require.NotNil(t, sess)
	select {
	case event := <-events:
		require.Equal(t, inboxTestID, event.TunnelID)
		require.Equal(t, "deleted", event.Reason)
	case <-ctx.Done():
		t.Fatal("buffered terminal event was lost")
	}
}

func testInboxReadyTimeout(t *testing.T) {
	closed := make(chan error, 1)
	server := newInboxWSTestServer(t, "", func(_ *smux.Session, control *smux.Stream) {
		_, err := control.Read(make([]byte, 1))
		closed <- err
	})
	mgr := newInboxManagerFixture(t, server.URL, false)
	ctx, cancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer cancel()
	sess, err := mgr.EnsureSessionContext(ctx)
	require.Nil(t, sess)
	require.Error(t, err)
	require.Nil(t, mgr.sess)
	select {
	case err := <-closed:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out control stream was not closed")
	}
}

func TestRecovery_KeepsStreamEncryptionAndDestinationPolicy(t *testing.T) {
	t.Run("encrypted gateway stream and denied destinations", testInboxEncryptedDestination)
	t.Run("server without encryption feature", func(t *testing.T) {
		server, dials, requested := upgradeCountingServer(t, "")
		mgr := newInboxManagerFixture(t, server.URL, true)
		sess, err := mgr.EnsureSessionContext(t.Context())
		require.Nil(t, sess)
		require.ErrorIs(t, err, errStreamEncryptionUnsupported)
		require.Equal(t, streamcrypto.VersionV2, requested.Load())
		require.EqualValues(t, 1, dials.Load())
	})
}

func testInboxEncryptedDestination(t *testing.T) {
	addr, cleanup := createTestTCPServer(t, func(conn net.Conn) {
		defer conn.Close()
		msg := make([]byte, 4)
		_, err := io.ReadFull(conn, msg)
		inboxFixtureSucceeded(t, err)
		assert.Equal(t, "ping", string(msg))
		_, err = conn.Write([]byte("pong"))
		inboxFixtureSucceeded(t, err)
	})
	defer cleanup()
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	gatewayPort, err := strconv.Atoi(port)
	require.NoError(t, err)

	peerDone := make(chan struct{})
	server := newInboxWSTestServer(t, streamcrypto.FeatureV2, func(sess *smux.Session, control *smux.Stream) {
		defer close(peerDone)
		_, err := io.WriteString(control, inboxReadyTestFrame)
		if !inboxFixtureSucceeded(t, err) {
			return
		}
		testInboxBridgePeer(t, sess, addr)
		testInboxDeniedDestination(t, sess, net.JoinHostPort("different.example", port))
		testInboxDeniedDestination(t, sess, net.JoinHostPort(host, strconv.Itoa(gatewayPort%65535+1)))
	})
	tunnel := &IncomingTunnel{
		ServerURL: server.URL, TunnelID: inboxTestID, Target: net.JoinHostPort(host, "9"),
		AllowedPorts: []int{gatewayPort}, Encryption: config.EncryptionSettings{Enabled: true, PSK: inboxTestPSK},
	}
	tunnel.Manager = NewInboxAttachmentManager(tunnel, managerTestSettings(), inboxTestGrant)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- StartDataPlaneServeIncomingContext(ctx, tunnel, managerTestSettings(), nil, nil) }()
	select {
	case <-peerDone:
	case <-time.After(4 * time.Second):
		t.Fatal("server streams did not complete")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("inbox client ignored shutdown")
	}
}

func testInboxBridgePeer(t *testing.T, session *smux.Session, addr string) {
	t.Helper()
	stream, preface, reader, ack := openInboxTestStream(t, session, addr)
	if stream == nil {
		return
	}
	defer stream.Close()
	if !assert.Contains(t, ack, streamcrypto.ClientNonceField) {
		return
	}
	peer := newV2ServerPeer(t, splitConn{Reader: reader, Writer: stream}, inboxTestPSK, inboxTestID, preface, strings.TrimSpace(ack))
	_, err := peer.Write([]byte("ping"))
	inboxFixtureSucceeded(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(peer, reply)
	inboxFixtureSucceeded(t, err)
	assert.Equal(t, "pong", string(reply))
}

func testInboxDeniedDestination(t *testing.T, session *smux.Session, addr string) {
	t.Helper()
	stream, _, _, ack := openInboxTestStream(t, session, addr)
	if stream != nil {
		defer stream.Close()
		assert.Contains(t, ack, errDestinationNotAllowed.Error())
		assert.NotContains(t, ack, streamcrypto.ClientNonceField)
	}
}

func openInboxTestStream(t *testing.T, session *smux.Session, addr string) (*smux.Stream, string, *bufio.Reader, string) {
	t.Helper()
	stream, err := session.OpenStream()
	if !inboxFixtureSucceeded(t, err) {
		return nil, "", nil, ""
	}
	inboxFixtureSucceeded(t, stream.SetDeadline(time.Now().Add(2*time.Second)))
	preface := fmt.Sprintf("{\"dst\":%q,\"proto\":\"tcp\",\"sid\":\"5e\"}", addr)
	_, err = io.WriteString(stream, preface+"\n")
	inboxFixtureSucceeded(t, err)
	reader := bufio.NewReader(stream)
	ack, err := reader.ReadString('\n')
	inboxFixtureSucceeded(t, err)
	return stream, preface, reader, ack
}

func newInboxManagerFixture(t *testing.T, serverURL string, encrypt bool) *Manager {
	t.Helper()
	tunnel := &IncomingTunnel{
		ServerURL: serverURL, TunnelID: inboxTestID,
		Encryption: config.EncryptionSettings{Enabled: encrypt, PSK: inboxTestPSK},
	}
	mgr := NewInboxAttachmentManager(tunnel, managerTestSettings(), inboxTestGrant)
	t.Cleanup(mgr.Close)
	return mgr
}

func inboxTestGrant(_ context.Context) (http.Header, bool, error) {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer account-token")
	headers.Set(headerDataPlaneAuth, "issued-key")
	headers.Set(protocolv1.AttachmentHeader, "one-use-ticket")
	return headers, false, nil
}

func newInboxWSTestServer(t *testing.T, features string, handle func(*smux.Session, *smux.Stream)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "dataplane", r.URL.Query().Get("scope"))
		assert.Equal(t, "data", r.URL.Query().Get("mode"))
		assert.Equal(t, inboxTestID, r.URL.Query().Get("tunnel_id"))
		assert.Equal(t, "Bearer account-token", r.Header.Get("Authorization"))
		assert.Equal(t, "issued-key", r.Header.Get(headerDataPlaneAuth))
		assert.Equal(t, "one-use-ticket", r.Header.Get(protocolv1.AttachmentHeader))
		headers := http.Header{}
		if features != "" {
			headers.Set(headerDataPlaneFeatures, features)
			assert.Equal(t, streamcrypto.VersionV2, r.Header.Get(streamcrypto.RequestHeader))
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, headers)
		if !inboxFixtureSucceeded(t, err) {
			return
		}
		defer conn.Close()
		session, err := smux.Server(wsconn.NewWSConn(conn), smux.DefaultConfig())
		if !inboxFixtureSucceeded(t, err) {
			return
		}
		defer session.Close()
		control, err := session.AcceptStream()
		if !inboxFixtureSucceeded(t, err) {
			return
		}
		defer control.Close()
		line, err := bufio.NewReader(control).ReadString('\n')
		if inboxFixtureSucceeded(t, err) && assert.Equal(t, "{\"proto\":\"control\"}\n", line) {
			handle(session, control)
		}
	}))
	t.Cleanup(server.Close)
	return server
}
