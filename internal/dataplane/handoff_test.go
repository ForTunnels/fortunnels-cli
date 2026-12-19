// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
	"github.com/fortunnels/client/shared/wsconn"
)

type handoffPeer struct {
	session *smux.Session
	control *smux.Stream
}

type handoffServer struct {
	t         *testing.T
	grant     string
	connected chan handoffPeer
	reject    atomic.Bool
	move      chan chan bool
	busy      bool
}

func (s *handoffServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.t
	if s.move == nil {
		assert.Equal(t, handoffFeature, r.Header.Get(handoffHeader))
	} else {
		assert.Equal(t, moveFeature, r.Header.Get(moveHeader))
	}
	assert.Equal(t, "dp-secret", r.Header.Get(headerDataPlaneAuth))
	assert.Equal(t, "original", r.URL.Query().Get("tunnel_id"))
	response := http.Header{}
	if s.move != nil {
		response.Set(moveHeader, moveFeature)
		if s.busy {
			assert.Equal(t, drainFeature, r.Header.Get(drainHeader))
			response.Set(drainHeader, drainFeature)
		}
	} else if r.URL.Query().Get("mode") == "handoff" {
		assert.Equal(t, s.grant, r.Header.Get(handoffGrant))
		assert.Equal(t, "2", r.Header.Get(handoffGeneration))
		if s.reject.Load() {
			http.Error(w, "rejected", http.StatusForbidden)
			return
		}
	} else {
		response.Set(handoffHeader, handoffFeature)
	}
	upgrader := websocket.Upgrader{}
	conn, err := upgrader.Upgrade(w, r, response)
	if !assert.NoError(t, err) {
		return
	}
	defer conn.Close()
	if ticket := r.Header.Get(moveTicket); ticket != "" && !s.stageMove(conn, ticket) {
		return
	}
	sess, err := smux.Server(wsconn.NewWSConn(conn), smux.DefaultConfig())
	if !assert.NoError(t, err) {
		return
	}
	defer sess.Close()
	ctrl, err := sess.AcceptStream()
	if !assert.NoError(t, err) {
		return
	}
	defer ctrl.Close()
	line, err := bufio.NewReader(ctrl).ReadString('\n')
	if !assert.NoError(t, err) || !assert.JSONEq(t, `{"proto":"control"}`, line) {
		return
	}
	s.connected <- handoffPeer{session: sess, control: ctrl}
	_, err = sess.AcceptStream()
	assert.Error(t, err)
}

func (s *handoffServer) peer(t *testing.T) handoffPeer {
	t.Helper()
	select {
	case p := <-s.connected:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("missing peer")
		return handoffPeer{}
	}
}

func handoffStream(t *testing.T, p handoffPeer, client dataPlaneSession) (*smux.Stream, *smux.Stream) {
	t.Helper()
	outgoing, err := p.session.OpenStream()
	require.NoError(t, err)
	incoming, err := client.AcceptStream()
	require.NoError(t, err)
	t.Cleanup(func() { _ = outgoing.Close(); _ = incoming.Close() })
	require.NoError(t, incoming.SetDeadline(time.Now().Add(5*time.Second)))
	return outgoing, incoming
}

func verifyHandoffStream(t *testing.T, out, in *smux.Stream, value string) {
	t.Helper()
	_, err := io.WriteString(out, value)
	require.NoError(t, err)
	data := make([]byte, len(value))
	_, err = io.ReadFull(in, data)
	require.NoError(t, err)
	require.Equal(t, value, string(data))
}

func TestHandoffParallelSessionPreservesOldStream(t *testing.T) {
	server := &handoffServer{t: t, grant: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), connected: make(chan handoffPeer, 2)}
	ws := httptest.NewServer(server)
	t.Cleanup(ws.Close)
	m := newManagerForTest(ws.URL, "original", "dp-secret", time.Millisecond, time.Second, managerTestSettings())
	m.SetLifecycleHandler(func(protocolv1.LifecycleEventPayload) { t.Error("unexpected terminal event") })
	t.Cleanup(m.Close)
	client, err := m.EnsureSessionContext(t.Context())
	require.NoError(t, err)
	group, ok := client.(*parallelSession)
	require.True(t, ok)
	first := server.peer(t)
	oldOut, oldIn := handoffStream(t, first, client)
	offer := handoffOffer{Event: handoffFeature, ID: "original", Grant: server.grant, Destination: 2}
	require.NoError(t, json.NewEncoder(first.control).Encode(offer))
	second := server.peer(t)
	verifyHandoffStream(t, oldOut, oldIn, "still serving")
	require.NoError(t, json.NewEncoder(second.control).Encode(handoffOffer{Event: "handoff-ready-v1", ID: "original", Destination: 2}))
	require.Eventually(t, func() bool { group.mu.Lock(); defer group.mu.Unlock(); return group.next != nil }, time.Second, time.Millisecond)
	newOut, newIn := handoffStream(t, second, client)
	verifyHandoffStream(t, newOut, newIn, "new work")
	verifyHandoffStream(t, oldOut, oldIn, "draining")
	require.NoError(t, oldIn.Close())
	require.Eventually(t, first.session.IsClosed, 2*time.Second, 10*time.Millisecond)
	verifyHandoffStream(t, newOut, newIn, "still serving")
}

func TestHandoffFailedDestinationPreservesOriginal(t *testing.T) {
	server := &handoffServer{t: t, grant: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), connected: make(chan handoffPeer, 2)}
	server.reject.Store(true)
	ws := httptest.NewServer(server)
	t.Cleanup(ws.Close)
	m := newManagerForTest(ws.URL, "original", "dp-secret", time.Millisecond, time.Second, managerTestSettings())
	m.SetLifecycleHandler(func(protocolv1.LifecycleEventPayload) { t.Error("unexpected terminal event") })
	t.Cleanup(m.Close)
	client, err := m.EnsureSessionContext(t.Context())
	require.NoError(t, err)
	group, ok := client.(*parallelSession)
	require.True(t, ok)
	first := server.peer(t)
	offer := handoffOffer{Event: handoffFeature, ID: "original", Grant: server.grant, Destination: 2}
	raw, err := json.Marshal(offer)
	require.NoError(t, err)
	group.offer(string(raw))
	require.Eventually(t, func() bool { group.mu.Lock(); defer group.mu.Unlock(); return !group.connecting && group.next == nil }, time.Second, time.Millisecond)
	out, in := handoffStream(t, first, client)
	verifyHandoffStream(t, out, in, "original")
}

func (s *handoffServer) stageMove(ws *websocket.Conn, ticket string) bool {
	t := s.t
	assert.Equal(t, s.grant, ticket)
	for _, expected := range []string{ticket, "ready"} {
		kind, proof, err := ws.ReadMessage()
		if err != nil {
			t.Errorf("reading proof: %v", err)
			return false
		}
		if !assert.Equal(t, websocket.TextMessage, kind) || !assert.Equal(t, expected, string(proof)) {
			return false
		}
		if expected == ticket && ws.WriteMessage(websocket.TextMessage, []byte("prepare")) != nil {
			return false
		}
	}
	decision := make(chan bool, 1)
	select {
	case s.move <- decision:
	case <-time.After(5 * time.Second):
		return false
	}
	select {
	case commit := <-decision:
		feature := moveFeature
		if s.busy {
			feature = drainFeature
		}
		return commit && ws.WriteMessage(websocket.TextMessage, []byte(feature)) == nil
	case <-time.After(5 * time.Second):
		return false
	}
}

func TestGatewayMoveRetryAndRepeat(t *testing.T) {
	server := &handoffServer{t: t, grant: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), connected: make(chan handoffPeer, 2), move: make(chan chan bool)}
	ws := httptest.NewServer(server)
	t.Cleanup(ws.Close)
	m := newManagerForTest(ws.URL, "original", "dp-secret", time.Millisecond, time.Second, managerTestSettings())
	m.SetLifecycleHandler(func(protocolv1.LifecycleEventPayload) { t.Error("unexpected terminal event") })
	t.Cleanup(m.Close)
	client, err := m.EnsureSessionContext(t.Context())
	require.NoError(t, err)
	group, ok := client.(*parallelSession)
	require.True(t, ok)
	first := server.peer(t)
	for step := range 3 {
		offer := handoffOffer{Event: moveFeature, ID: "original", Grant: server.grant, Source: int64(step + 1)}
		require.NoError(t, json.NewEncoder(first.control).Encode(offer))
		select {
		case commit := <-server.move:
			if step == 0 {
				commit <- false
			} else {
				if closeErr := first.session.Close(); closeErr != nil {
					require.ErrorIs(t, closeErr, net.ErrClosed)
				}
				require.Eventually(t, func() bool { group.mu.Lock(); defer group.mu.Unlock(); return group.ended }, time.Second, time.Millisecond)
				require.False(t, client.IsClosed())
				commit <- true
				first = server.peer(t)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("no prepared client")
		}
		require.Eventually(t, func() bool { group.mu.Lock(); defer group.mu.Unlock(); return !group.connecting }, time.Second, time.Millisecond)
		current, err := m.EnsureSessionContext(t.Context())
		require.NoError(t, err)
		require.Same(t, client, current)
		out, in := handoffStream(t, first, client)
		verifyHandoffStream(t, out, in, "same logical session")
		require.NoError(t, out.Close())
		require.NoError(t, in.Close())
		require.Eventually(t, func() bool { return first.session.NumStreams() == 1 }, time.Second, time.Millisecond)
	}
}

func TestGatewayBusyMovePreservesEachPhysicalStream(t *testing.T) {
	server := &handoffServer{t: t, grant: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), connected: make(chan handoffPeer, 2), move: make(chan chan bool), busy: true}
	ws := httptest.NewServer(server)
	t.Cleanup(ws.Close)
	m := newManagerForTest(ws.URL, "original", "dp-secret", time.Millisecond, time.Second, managerTestSettings())
	m.SetLifecycleHandler(func(protocolv1.LifecycleEventPayload) { t.Error("unexpected terminal event") })
	t.Cleanup(m.Close)
	client, err := m.EnsureSessionContext(t.Context())
	require.NoError(t, err)
	previous := server.peer(t)
	first, oldStream := handoffStream(t, previous, client)
	for _, activate := range []bool{false, true} {
		offer := handoffOffer{Event: drainFeature, ID: "original", Grant: server.grant, Source: 7}
		require.NoError(t, json.NewEncoder(previous.control).Encode(offer))
		select {
		case commit := <-server.move:
			verifyHandoffStream(t, first, oldStream, "during preparation")
			commit <- activate
		case <-time.After(4 * time.Second):
			t.Fatal("busy session was not prepared")
		}
		group, ok := client.(*parallelSession)
		require.True(t, ok)
		require.Eventually(t, func() bool { group.mu.Lock(); defer group.mu.Unlock(); return !group.connecting }, time.Second, time.Millisecond)
		verifyHandoffStream(t, first, oldStream, "original still serving")
	}
	current := server.peer(t)
	second, newStream := handoffStream(t, current, client)
	verifyHandoffStream(t, second, newStream, "new work")
	verifyHandoffStream(t, first, oldStream, "old work")
	_ = previous.session.Close()
	_, err = oldStream.Read(make([]byte, 1))
	require.Error(t, err)
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	verifyHandoffStream(t, second, newStream, "after retirement")
}
