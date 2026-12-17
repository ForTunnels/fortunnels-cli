// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestLifecyclePoll_Check(t *testing.T) {
	for _, tt := range []struct {
		name     string
		code     int
		body     string
		terminal bool
		status   string
	}{
		{"exists", http.StatusOK, `{"exists":true}`, false, ""},
		{"deleted", http.StatusOK, `{"exists":false}`, true, ""},
		{"expired", http.StatusOK, `{"exists":true,"status":"expired"}`, true, StatusExpired},
		{"missing exists", http.StatusOK, `{"id":"t1"}`, true, ""},
		{"invalid exists type", http.StatusOK, `{"exists":"yes"}`, false, ""},
		{"invalid JSON", http.StatusOK, "invalid json", false, ""},
		{"unauthorized", http.StatusUnauthorized, "", true, ""},
		{"forbidden", http.StatusForbidden, "", true, ""},
		{"internal error", http.StatusInternalServerError, "", false, ""},
		{"unavailable", http.StatusServiceUnavailable, `{"exists":false}`, false, ""},
		{"rate limited", http.StatusTooManyRequests, `{"exists":false}`, false, ""},
		{"bad gateway", http.StatusBadGateway, `{"exists":false}`, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.code)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()

			poll := LifecyclePoll{Client: server.Client(), ServerURL: server.URL, ID: "t1"}
			result := poll.check(t.Context())
			assert.Equal(t, tt.terminal, result.terminal)
			assert.Equal(t, tt.code, result.statusCode)
			assert.Equal(t, tt.status, result.status)
			assert.NoError(t, result.reason)
		})
	}
}

func TestLifecyclePoll_Authentication(t *testing.T) {
	for _, tt := range []struct{ name, bearer, wantAuth, wantCookie string }{
		{"bearer", "my-bearer-token", "Bearer my-bearer-token", ""},
		{"cookie jar", "", "", "session=test-session"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, tt.wantAuth, r.Header.Get("Authorization"))
				assert.Equal(t, tt.wantCookie, r.Header.Get("Cookie"))
				_, _ = io.WriteString(w, `{"exists":true}`)
			}))
			defer server.Close()

			client := server.Client()
			if tt.wantCookie != "" {
				jar, err := cookiejar.New(nil)
				require.NoError(t, err)
				origin, err := url.Parse(server.URL)
				require.NoError(t, err)
				jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "test-session"}})
				client.Jar = jar
			}
			poll := LifecyclePoll{Client: client, ServerURL: server.URL, ID: "t1", Bearer: tt.bearer}
			result := poll.check(t.Context())
			assert.False(t, result.terminal)
			assert.Equal(t, http.StatusOK, result.statusCode)
		})
	}
}

func TestDecodeTunnelClosePayloadReason(t *testing.T) {
	tests := []struct {
		name     string
		msg      map[string]interface{}
		expected string
	}{
		{
			name:     "valid reason",
			msg:      map[string]interface{}{"payload": map[string]interface{}{"reason": "user_request"}},
			expected: "user_request",
		},
		{
			name:     "no payload",
			msg:      map[string]interface{}{"type": "tunnel_closed"},
			expected: "unknown",
		},
		{
			name:     "no reason field",
			msg:      map[string]interface{}{"payload": map[string]interface{}{"other": "value"}},
			expected: "unknown",
		},
		{
			name:     "empty reason",
			msg:      map[string]interface{}{"payload": map[string]interface{}{"reason": ""}},
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := envelopeFromMap(tt.msg)
			msg.Type = protocolv1.EventTunnelClosed
			result, ok := decodeLifecyclePayload(msg, "")
			assert.True(t, ok)
			assert.Equal(t, tt.expected, result.Reason, "decodeTunnelClosePayload() reason = %v, want %v")
		})
	}
}

func TestHandleControlMessage(t *testing.T) {
	tests := []struct {
		name         string
		msg          map[string]interface{}
		shouldReturn bool
	}{
		{
			name:         "pong message",
			msg:          map[string]interface{}{"type": "pong"},
			shouldReturn: false,
		},
		{
			name:         "tunnel_closed",
			msg:          map[string]interface{}{"type": "tunnel_closed", "payload": map[string]interface{}{"reason": "deleted"}},
			shouldReturn: true,
		},
		{
			name:         "subscribed",
			msg:          map[string]interface{}{"type": "subscribed"},
			shouldReturn: false,
		},
		{
			name:         "error message",
			msg:          map[string]interface{}{"type": "error", "payload": map[string]interface{}{"message": "test error"}},
			shouldReturn: false,
		},
		{
			name:         "tunnel updated paused",
			msg:          map[string]interface{}{"type": "tunnel_updated", "payload": map[string]interface{}{"status": "paused"}},
			shouldReturn: false,
		},
		{
			name:         "unknown type",
			msg:          map[string]interface{}{"type": "unknown"},
			shouldReturn: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ackCh := make(chan struct{}, 1)
			intervalCh := make(chan time.Duration, 1)
			done := make(chan struct{})
			lastStatus := ""
			var doneOnce sync.Once

			result := handleControlMessage(tt.msg, ackCh, intervalCh, done, &doneOnce, &lastStatus)
			assert.Equal(t, tt.shouldReturn, result, "handleControlMessage() = %v, want %v")
		})
	}
}

func TestHandleControlMessageRepeatedTunnelUpdatedStatus(t *testing.T) {
	msg := map[string]interface{}{"type": "tunnel_updated", "payload": map[string]interface{}{"status": statusPaused}}
	ackCh := make(chan struct{}, 1)
	intervalCh := make(chan time.Duration, 1)
	done := make(chan struct{})
	var doneOnce sync.Once
	lastStatus := ""

	output := captureStdout(t, func() {
		result := handleControlMessage(msg, ackCh, intervalCh, done, &doneOnce, &lastStatus)
		assert.False(t, result)
		result = handleControlMessage(msg, ackCh, intervalCh, done, &doneOnce, &lastStatus)
		assert.False(t, result)
	})

	select {
	case <-done:
		t.Fatal("done channel should not be closed for non-terminal status update")
	default:
	}
	assert.Equal(t, 1, strings.Count(output, "Tunnel status changed to paused on server\n"))
}

func TestHandleControlMessageSuppressesInitialActive(t *testing.T) {
	msg := map[string]interface{}{"type": "tunnel_updated", "payload": map[string]interface{}{"status": statusActive}}
	ackCh := make(chan struct{}, 1)
	intervalCh := make(chan time.Duration, 1)
	done := make(chan struct{})
	var doneOnce sync.Once
	lastStatus := statusActive

	output := captureStdout(t, func() {
		result := handleControlMessage(msg, ackCh, intervalCh, done, &doneOnce, &lastStatus)
		assert.False(t, result)
	})

	select {
	case <-done:
		t.Fatal("done channel should not be closed for active status update")
	default:
	}
	assert.Equal(t, 0, strings.Count(output, "Tunnel status changed to active on server"))
}

func TestTunnelStatusFromPayload(t *testing.T) {
	tests := []struct {
		name     string
		payload  protocolv1.TunnelListResponse
		expected string
	}{
		{
			name:     "uses typed top-level status",
			payload:  protocolv1.TunnelListResponse{Status: statusActive},
			expected: statusActive,
		},
		{
			name:     "empty when no status",
			payload:  protocolv1.TunnelListResponse{},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual := tunnelStatusFromPayload(&tt.payload)
			assert.Equal(t, tt.expected, actual)
		})
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() failed: %v", err)
	}
	defer func() {
		os.Stdout = origStdout
	}()

	os.Stdout = w
	fn()

	if err := w.Close(); err != nil {
		t.Logf("failed to close stdout pipe writer: %v", err)
	}

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	if err := r.Close(); err != nil {
		t.Logf("failed to close stdout pipe reader: %v", err)
	}
	return buf.String()
}

func TestNotifyAckReceived(t *testing.T) {
	ackCh := make(chan struct{}, 1)
	notifyAckReceived(ackCh)

	select {
	case <-ackCh:
		// Good, ACK was sent
	case <-time.After(100 * time.Millisecond):
		t.Error("notifyAckReceived() did not send ACK")
	}
}

func TestNotifyAckReceived_FullChannel(t *testing.T) {
	ackCh := make(chan struct{}, 1)
	ackCh <- struct{}{} // Fill channel
	// Should not block
	notifyAckReceived(ackCh)
	assert.Len(t, ackCh, 1, "a full channel keeps its single pending ack")
}

func TestUpdateFallbackInterval(t *testing.T) {
	intervalCh := make(chan time.Duration, 1)
	updateFallbackInterval(intervalCh, 5*time.Second)

	select {
	case d := <-intervalCh:
		assert.Equal(t, 5*time.Second, d, "updateFallbackInterval() = %v, want %v")
	case <-time.After(100 * time.Millisecond):
		t.Error("updateFallbackInterval() did not send interval")
	}
}

func TestUpdateFallbackInterval_Zero(t *testing.T) {
	intervalCh := make(chan time.Duration, 1)
	updateFallbackInterval(intervalCh, 0)

	select {
	case <-intervalCh:
		t.Error("updateFallbackInterval() should not send zero interval")
	case <-time.After(100 * time.Millisecond):
		// Good, nothing sent
	}
}
