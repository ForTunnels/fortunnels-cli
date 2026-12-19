// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package lifecycle

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestServerTextLimitsDisplayedRunes(t *testing.T) {
	text := strings.Repeat("界", 512)
	assert.Equal(t, text, ServerText([]byte(`"\u0000\u202e`+text+`overflow"`)))
	assert.Empty(t, ServerText([]byte(`{}`)))
}

func TestRecordRejectsUnrelatedEvents(t *testing.T) {
	tests := []struct{ name, raw string }{
		{"unrelated event", `{"event":"other","tunnel_id":"t","outcome":{"action":"stop_error"}}`},
		{"foreign legacy close", `{"event":"tunnel_closed","tunnel_id":"other"}`},
		{"foreign stop", `{"event":"tunnel_updated","tunnel_id":"other","outcome":{"action":"stop_ok"}}`},
		{"unscoped stop", `{"event":"tunnel_closed","outcome":{"action":"stop_error"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record WatchRecord
			require.NoError(t, json.Unmarshal([]byte(tt.raw), &record))
			_, ok := record.ForTunnel("t")
			require.False(t, ok)
		})
	}
}

func TestRecordForTunnel(t *testing.T) {
	tests := []struct {
		name, raw string
		reason    string
		outcome   *protocolv1.LifecycleOutcome
		terminal  bool
	}{
		{
			name:     "closed tunnel cannot continue",
			raw:      `{"event":"tunnel_closed","tunnel_id":"t","outcome":{"action":"continue"}}`,
			reason:   protocolv1.ReasonUnknown,
			outcome:  &protocolv1.LifecycleOutcome{Action: protocolv1.ActionStopOK},
			terminal: true,
		},
		{
			name:     "legacy close without ID",
			raw:      `{"event":"tunnel_closed"}`,
			reason:   protocolv1.ReasonUnknown,
			terminal: true,
		},
		{
			name:    "continue update discards message",
			raw:     `{"event":"tunnel_updated","tunnel_id":"t","outcome":{"action":"continue","message":"ignored"}}`,
			outcome: &protocolv1.LifecycleOutcome{Action: protocolv1.ActionContinue},
		},
		{
			name:     "stop sanitizes message",
			raw:      `{"event":"tunnel_updated","tunnel_id":"t","outcome":{"action":"stop_error","message":"  bad\u001b\u202e text  "}}`,
			outcome:  &protocolv1.LifecycleOutcome{Action: protocolv1.ActionStopError, Message: "bad text"},
			terminal: true,
		},
		{
			name:     "malformed message preserves stop and close reason",
			raw:      `{"event":"tunnel_closed","tunnel_id":"t","reason":"expired","outcome":{"action":"stop_ok","message":42}}`,
			reason:   "expired",
			outcome:  &protocolv1.LifecycleOutcome{Action: protocolv1.ActionStopOK},
			terminal: true,
		},
		{
			name:     "malformed action preserves legacy expiry",
			raw:      `{"event":"tunnel_updated","tunnel_id":"t","status":"expired","outcome":{"action":false}}`,
			terminal: true,
		},
		{
			name: "unknown action ignored",
			raw:  `{"event":"tunnel_updated","tunnel_id":"t","outcome":{"action":"future"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record WatchRecord
			require.NoError(t, json.Unmarshal([]byte(tt.raw), &record))
			payload, ok := record.ForTunnel("t")
			require.True(t, ok)
			require.Equal(t, tt.reason, payload.Reason)
			require.Equal(t, tt.outcome, payload.Outcome)
			require.Equal(t, tt.terminal, TerminalEvent(record.Event, &payload))
		})
	}
}
