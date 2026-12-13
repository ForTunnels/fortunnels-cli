// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestTrafficQuota_InBandFlatLifecyclePayload(t *testing.T) {
	resetAt := "2026-10-01T00:00:00Z"
	wire := `{"event":"tunnel_closed","tunnel_id":"tunnel-1","reason":"monthly_traffic","reset_at":"` + resetAt + `"}` + "\n"
	received := make(chan protocolv1.LifecycleEventPayload, 1)
	readLifecycleControlStream(strings.NewReader(wire), lifecycleSetup{handler: func(payload protocolv1.LifecycleEventPayload) {
		received <- payload
	}})

	payload := <-received
	require.Equal(t, protocolv1.ReasonMonthlyTraffic, payload.Reason)
	require.NotNil(t, payload.ResetAt)
	require.Equal(t, resetAt, payload.ResetAt.UTC().Format(time.RFC3339))
}

func TestTrafficQuota_TransportCancellationNoRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	var starts atomic.Int32
	strategy := contextStrategy("", "", "", func(ctx context.Context) error {
		starts.Add(1)
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})

	done := make(chan error, 1)
	go func() { done <- strategy.RunContext(ctx) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("transport attempt did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("transport attempt did not stop on cancellation")
	}
	require.Equal(t, int32(1), starts.Load())
}

func TestTrafficQuota_TransportCancellationStopsReconnectDial(t *testing.T) {
	requestStarted := make(chan struct{}, 1)
	releaseRequest := make(chan struct{})
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		requestStarted <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-releaseRequest:
		}
	}))
	defer func() {
		close(releaseRequest)
		server.Close()
	}()

	mgr := NewManager(server.URL, "tunnel-1", "signed-token", time.Second, time.Second, config.RuntimeSettings{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := mgr.EnsureSessionContext(ctx)
		done <- err
	}()

	select {
	case <-requestStarted:
	case <-time.After(time.Second):
		t.Fatal("initial data-plane dial did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("quota cancellation did not abort the in-flight reconnect dial")
	}
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, int32(1), attempts.Load(), "quota cancellation must not start another dial")
}

func TestLifecycleOutcomeFlatEvents(t *testing.T) {
	const frames = `{"event":"tunnel_closed","tunnel_id":"other","outcome":{"action":"stop_ok"}}
{"event":"unrelated","tunnel_id":"t","outcome":{"action":"stop_error"}}
{"event":"tunnel_updated","tunnel_id":"t","status":"expired","outcome":{"action":"continue"}}
{"event":"tunnel_updated","tunnel_id":"t","reason":"future","outcome":{"action":"stop_error","message":"new reason"}}
{"event":"tunnel_closed","tunnel_id":"t","reason":"late"}
`
	var events []protocolv1.LifecycleEventPayload
	setup := lifecycleSetup{tunnelID: "t", handler: func(payload protocolv1.LifecycleEventPayload) {
		events = append(events, payload)
	}}
	readLifecycleControlStream(strings.NewReader(frames), setup)
	require.Len(t, events, 1)
	require.Equal(t, "future", events[0].Reason)
	require.Equal(t, &protocolv1.LifecycleOutcome{Action: protocolv1.ActionStopError, Message: "new reason"}, events[0].Outcome)

	const legacy = `{"event":"tunnel_closed","tunnel_id":"t","reason":"monthly_traffic","outcome":{"action":5}}`
	readLifecycleControlStream(strings.NewReader(legacy+"\n"), setup)
	require.Len(t, events, 2)
	require.Nil(t, events[1].Outcome)
	require.Equal(t, protocolv1.ReasonMonthlyTraffic, events[1].Reason)
}
