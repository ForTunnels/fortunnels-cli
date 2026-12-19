// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package lifecycle decodes tunnel lifecycle records from the client wire
// protocol into safe process actions.
package lifecycle

import (
	"encoding/json"
	"strings"

	"github.com/fortunnels/client/internal/terminal"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// ServerText decodes optional display text independently of the rest of the
// record. It never interprets the text as a command, address or format string.
func ServerText(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return strings.TrimSpace(terminal.SanitizeText(value))
}

// DecodeOutcome accepts only the fixed process actions. A closed tunnel cannot
// keep serving, even if a contradictory server asks it to continue.
func DecodeOutcome(raw json.RawMessage, closed bool) *protocolv1.LifecycleOutcome {
	var wire struct {
		Action  string          `json:"action"`
		Message json.RawMessage `json:"message"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return nil
	}
	switch wire.Action {
	case protocolv1.ActionContinue:
		if closed {
			return &protocolv1.LifecycleOutcome{Action: protocolv1.ActionStopOK}
		}
		return &protocolv1.LifecycleOutcome{Action: wire.Action}
	case protocolv1.ActionStopOK, protocolv1.ActionStopError:
		return &protocolv1.LifecycleOutcome{Action: wire.Action, Message: ServerText(wire.Message)}
	default:
		return nil
	}
}

// WatchRecord reads either a watch payload or a flat control-stream event.
// The raw field shields the legacy fields from incompatible extensions.
type WatchRecord struct {
	protocolv1.LifecycleEventPayload
	Event      string          `json:"event"`
	RawOutcome json.RawMessage `json:"outcome"`
}

// ForTunnel checks the event type and scope before applying any action. Older
// watches can send a legacy close with no ID on a single-tunnel subscription.
func (r *WatchRecord) ForTunnel(id string) (protocolv1.LifecycleEventPayload, bool) {
	closed := r.Event == protocolv1.EventTunnelClosed
	if !closed && r.Event != protocolv1.EventTunnelUpdated {
		return protocolv1.LifecycleEventPayload{}, false
	}
	p := r.LifecycleEventPayload
	p.Outcome = DecodeOutcome(r.RawOutcome, closed)
	if id != "" && p.TunnelID != id && (p.TunnelID != "" || p.Outcome != nil) {
		return protocolv1.LifecycleEventPayload{}, false
	}
	if closed && p.Reason == "" {
		p.Reason = protocolv1.ReasonUnknown
	}
	return p, true
}

// TerminalEvent determines whether a stream should stop reading. Legacy
// servers communicate terminal state by closing or reporting expiry.
func TerminalEvent(event string, p *protocolv1.LifecycleEventPayload) bool {
	if p.Outcome != nil {
		return p.Outcome.Action != protocolv1.ActionContinue
	}
	return event == protocolv1.EventTunnelClosed || p.Status == protocolv1.StatusExpired
}
