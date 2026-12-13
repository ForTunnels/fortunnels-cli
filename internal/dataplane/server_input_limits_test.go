// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	dtls "github.com/pion/dtls/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

type limiterTestStream struct {
	io.ReadWriter
	mu     sync.Mutex
	closed bool
}

func (s *limiterTestStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *limiterTestStream) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func TestStreamLimiter_ClosesStreamsOverTheLimitAndFreesSlots(t *testing.T) {
	limiter := newStreamLimiter(2)
	release := make(chan struct{})
	served := make(chan struct{}, 3)
	serve := func(io.ReadWriteCloser) {
		served <- struct{}{}
		<-release
	}
	first, second, extra := &limiterTestStream{}, &limiterTestStream{}, &limiterTestStream{}

	limiter.dispatch(first, serve)
	limiter.dispatch(second, serve)
	<-served
	<-served
	limiter.dispatch(extra, serve)

	assert.True(t, extra.isClosed(), "a stream over the limit must be closed at once")
	assert.False(t, first.isClosed())
	close(release)
	require.Eventually(t, func() bool { return len(limiter.slots) == 0 }, time.Second, 5*time.Millisecond)
	later := &limiterTestStream{}
	limiter.dispatch(later, func(io.ReadWriteCloser) { served <- struct{}{} })
	select {
	case <-served:
	case <-time.After(time.Second):
		t.Fatal("a freed slot was not reused")
	}
	assert.False(t, later.isClosed())
}

// endlessReader returns the same byte forever, like a server that never ends
// a lifecycle event line.
type endlessReader byte

func (r endlessReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func TestReadLifecycleControlStream_EndsOnEndlessEvent(t *testing.T) {
	stream := io.MultiReader(strings.NewReader(`{"event":"tunnel_closed","reason":"`), endlessReader('a'))
	called := false
	done := make(chan struct{})

	go func() {
		defer close(done)
		readLifecycleControlStream(stream, lifecycleSetup{handler: func(protocolv1.LifecycleEventPayload) { called = true }})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("an endless lifecycle event was read without bound")
	}
	assert.False(t, called)
}

func TestHandshakeDTLS_TimesOutAndStaysRetryable(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	conn, err := dtls.DialWithOptions("udp", silent.LocalAddr().(*net.UDPAddr), dtls.WithServerName("127.0.0.1"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	started := time.Now()
	err = handshakeDTLS(ctx, conn, 100*time.Millisecond)

	require.Error(t, err)
	require.NoError(t, ctx.Err(), "the attempt must end on the handshake timeout, not on the test deadline")
	assert.Less(t, time.Since(started), 3*time.Second)
	var permanent permanentError
	assert.False(t, errors.As(err, &permanent), "a handshake timeout must stay retryable: %v", err)
}

func TestLegacyUDPPeer_PinsFirstSender(t *testing.T) {
	first := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	sameAgain := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	other := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5001}
	var peer legacyUDPPeer

	require.Nil(t, peer.current())
	assert.True(t, peer.admit(first))
	assert.True(t, peer.admit(sameAgain))
	assert.False(t, peer.admit(other), "another local sender must not take over the replies")
	assert.Equal(t, first, peer.current())
}

func TestStartUDPLocalToPackets_DropsSecondSenderAndKeepsReplies(t *testing.T) {
	local, first, second := dtlsTestLocalSocket(t), dtlsTestLocalSocket(t), dtlsTestLocalSocket(t)
	forwarded := make(chan string, 4)
	peer := &legacyUDPPeer{}
	errCh := make(chan error, 1)
	startUDPLocalToPackets(func(p []byte) error { forwarded <- string(p); return nil }, 0, local, errCh, peer)
	localAddr := local.LocalAddr().(*net.UDPAddr)

	_, err := first.WriteToUDP([]byte("from-first"), localAddr)
	require.NoError(t, err)
	require.Equal(t, "from-first", <-forwarded)
	_, err = second.WriteToUDP([]byte("from-second"), localAddr)
	require.NoError(t, err)
	_, err = first.WriteToUDP([]byte("first-again"), localAddr)
	require.NoError(t, err)

	require.Equal(t, "first-again", <-forwarded, "the second sender's datagram must be dropped")
	assert.Equal(t, first.LocalAddr().String(), peer.current().String())
	require.NoError(t, local.Close())
	<-errCh
}
