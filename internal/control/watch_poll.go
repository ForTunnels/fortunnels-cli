// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fortunnels/client/internal/lifecycle"
	"github.com/fortunnels/client/internal/serverorigin"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

type pollResult struct {
	terminal   bool
	status     string
	statusCode int
	reason     error
}

func (p *LifecyclePoll) check(parent context.Context) pollResult {
	timeout := p.Client.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", p.ServerURL+"/api/tunnels?id="+url.QueryEscape(p.ID), http.NoBody)
	if err != nil {
		return pollResult{}
	}
	if strings.TrimSpace(p.Bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+p.Bearer)
	}
	resp, err := p.Client.Do(req)
	if requestErr := serverorigin.RedactRedirectError(err, p.Client.CheckRedirect != nil); requestErr != nil {
		if serverorigin.IsRedirectError(requestErr) {
			return pollResult{terminal: true, reason: requestErr}
		}
		return pollResult{}
	}
	defer resp.Body.Close()

	// 401/403 from GET /api/tunnels?id=<id> means tunnel removed or access revoked for this session/token.
	// One answer is reported as terminal here; the poll loop requires authFailureConfirmations in a row.
	if resp.StatusCode == http.StatusForbidden && protocolv1.TrustClientSupport(p.ServerURL) {
		if refusal := protocolv1.ReadClientRefusal(resp.Body); refusal != nil {
			return pollResult{terminal: true, reason: refusal, statusCode: resp.StatusCode}
		}
	}
	if isAuthRejection(resp.StatusCode) {
		logDebug("%d from GET /api/tunnels → terminal (tunnel removed or access revoked)", resp.StatusCode)
		return pollResult{terminal: true, statusCode: resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		return pollResult{statusCode: resp.StatusCode}
	}

	return p.decode(resp.Body)
}

// Only a successful, well-formed status response can request a replacement.
// Quota exhaustion, deletion and expiry always take priority over recovery.
func (p *LifecyclePoll) decode(body io.Reader) pollResult {
	result := pollResult{statusCode: http.StatusOK}
	var wire struct {
		protocolv1.TunnelListResponse
		RawOutcome json.RawMessage `json:"outcome"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxTunnelResponseBytes)).Decode(&wire); err != nil {
		return result
	}
	payload := wire.TunnelListResponse
	for i := range payload.Tunnels {
		if id := payload.Tunnels[i].ID; p.ID != "" && id != "" && id != p.ID {
			return result
		}
	}
	if payload.Exists {
		p.Notices.observe(payload.ClientSupport)
	}
	result.status = tunnelStatusFromPayload(&payload)
	outcome := lifecycle.DecodeOutcome(wire.RawOutcome, false)
	if outcome == nil {
		result.reason = trafficQuotaErrorFromPayload(&payload, p.ID)
		result.terminal = result.reason != nil || !payload.Exists || result.status == StatusExpired
	} else if outcome.Action != protocolv1.ActionContinue {
		result.terminal = true
		result.reason = terminalOutcome(outcome)
	}

	// Continuing an inactive reserved address requires a replacement session.
	if !result.terminal && payload.Exists && result.status == statusNotActive && p.canRecoverReservation(payload.Tunnels) {
		result.terminal = true
		result.reason = ErrReservationInactive
	}
	return result
}
