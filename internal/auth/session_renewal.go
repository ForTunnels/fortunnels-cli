// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// RunSessionRenewal periodically touches the current password session while the tunnel
// is serving. The tunnel lifecycle watcher independently decides when serving should end.
func RunSessionRenewal(ctx context.Context, client *http.Client, serverURL string) {
	probe := &http.Client{
		Transport: client.Transport,
		Jar:       client.Jar,
		Timeout:   client.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// Leave room for multiple attempts before a two-minute idle cookie expires.
	// Waiting from completion also keeps a delayed request from queuing another probe.
	const interval = 25 * time.Second
	timer := time.NewTimer(interval)
	defer timer.Stop()
	previouslyConfirmed := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if ctx.Err() != nil {
				return
			}
			confirmed := touchSession(ctx, probe, serverURL)
			if !confirmed && previouslyConfirmed && ctx.Err() == nil {
				slog.WarnContext(ctx, "Could not confirm the serving session. Will retry at the next session check.")
			}
			previouslyConfirmed = confirmed
			timer.Reset(interval)
		}
	}
}

func touchSession(parent context.Context, probe *http.Client, serverURL string) bool {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	req, err := sessionInfoRequest(ctx, serverURL)
	if err != nil {
		return false
	}
	resp, err := probe.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	const maxResponseBytes = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return false
	}
	var result struct {
		Authenticated bool `json:"authenticated"`
	}
	return json.Unmarshal(body, &result) == nil && result.Authenticated
}
