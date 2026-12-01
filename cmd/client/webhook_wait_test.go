// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fortunnels/client/internal/webhookapi"
)

// A timeout_ms of 0 selects the server's maximum wait, so sending it at the end
// of the deadline would overshoot --timeout by up to 30 seconds.
func TestWebhookWaitNeverRequestsZeroTimeout(t *testing.T) {
	var mu sync.Mutex
	var requested []int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TimeoutMS int `json:"timeout_ms"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		requested = append(requested, body.TimeoutMS)
		mu.Unlock()
		writeJSON(w, 408, map[string]any{"code": "wait_timeout", "message": "no matching event"})
	}))
	t.Cleanup(ts.Close)

	code, _, _ := captureCLI(t, "wait", "--api-url", ts.URL, "--api-token", "test-token",
		"--endpoint", "ep-1", "--timeout", "150")
	if code != exitFail {
		t.Fatalf("exit=%d want %d", code, exitFail)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requested) == 0 {
		t.Fatal("the CLI sent no wait request")
	}
	for _, ms := range requested {
		if ms < 1 || ms > 150 {
			t.Fatalf("wait request asked for %d ms; want 1..150", ms)
		}
	}
}

func TestWaitSliceMS(t *testing.T) {
	for _, tt := range []struct {
		remaining time.Duration
		step      int
		want      int
	}{
		{remaining: 45 * time.Second, step: 30000, want: 30000},
		{remaining: 1500 * time.Millisecond, step: 30000, want: 1500},
		{remaining: 400 * time.Microsecond, step: 30000, want: 1},
	} {
		if got := waitSliceMS(tt.remaining, tt.step); got != tt.want {
			t.Errorf("waitSliceMS(%s, %d) = %d, want %d", tt.remaining, tt.step, got, tt.want)
		}
	}
}

func TestWebhookWaitAndAssertBoundSlowRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Bound the test server even if the client ignores --timeout.
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	t.Cleanup(server.Close)
	for _, name := range []string{"wait", "assert"} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			code, _, stderr := captureCLI(t, name, "--api-url", server.URL, "--api-token", "test-token",
				"--endpoint", "ep-1", "--timeout", "100")
			if code != exitFail || !strings.Contains(stderr, "no matching event within 100 ms") {
				t.Fatalf("%s exit=%d stderr=%q, want a wait timeout", name, code, stderr)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("%s took %s for a 100 ms timeout", name, elapsed)
			}
		})
	}
}

func TestWebhookPollDeadlineInterruptsRetryDelay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusRequestTimeout, map[string]any{"code": "wait_timeout"})
	}))
	t.Cleanup(server.Close)
	client := webhookapi.NewWebhookClient(server.URL, "test-token")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := pollWebhookEvent(ctx, client, webhookapi.WaitRequest{EndpointID: "ep-1", TimeoutMS: 1})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("poll error=%v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Errorf("retry delay exceeded poll deadline, elapsed=%s", elapsed)
	}
}

func TestWebhookPollUsesFinalWindow(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			writeJSON(w, http.StatusRequestTimeout, map[string]any{"code": "wait_timeout"})
			return
		}
		writeJSON(w, http.StatusOK, webhookapi.WaitResponse{
			Matched: true, Event: &webhookapi.WebhookClientEvent{ID: "event-final"},
		})
	}))
	t.Cleanup(server.Close)
	client := webhookapi.NewWebhookClient(server.URL, "test-token")
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Millisecond)
	defer cancel()

	resp, err := pollWebhookEvent(ctx, client, webhookapi.WaitRequest{EndpointID: "ep-1", TimeoutMS: 1})
	if err != nil || !resp.Matched || resp.Event == nil || resp.Event.ID != "event-final" {
		t.Fatalf("poll result=%+v error=%v, want a match from the final poll", resp, err)
	}
}

func TestWebhookWaitExpiredUsesPollResult(t *testing.T) {
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	deadlineErr := fmt.Errorf("request failed: %w", context.DeadlineExceeded)
	for _, tt := range []struct {
		name string
		ctx  context.Context
		resp webhookapi.WaitResponse
		err  error
		want bool
	}{
		{name: "completed match", ctx: expired, resp: webhookapi.WaitResponse{Matched: true, Event: &webhookapi.WebhookClientEvent{}}},
		{name: "completed API error", ctx: expired, err: &webhookapi.Error{Status: http.StatusForbidden}},
		{name: "command deadline", ctx: expired, err: deadlineErr, want: true},
		{name: "transport timeout", ctx: t.Context(), err: deadlineErr},
		{name: "unmatched response", ctx: t.Context(), want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := webhookWaitExpired(tt.ctx, tt.resp, tt.err); got != tt.want {
				t.Errorf("webhookWaitExpired() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestWebhookMockListCapabilityUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "capability_unavailable", "message": "mock capability is not enabled"})
	}))
	defer server.Close()
	code, _, stderr := captureCLI(t, "mock", "list", "--api-url", server.URL, "--api-token", "test-token", "--endpoint", "ep-1")
	if code != exitError || !strings.Contains(stderr, "capability_unavailable") || !strings.Contains(stderr, "mock capability is not enabled") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}
