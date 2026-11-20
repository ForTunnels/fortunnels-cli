// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Wire codes the server uses for reserved-address refusals.
const (
	CodeAddressInUse        = "address_in_use"
	CodeAddressUnavailable  = "address_unavailable"
	CodeReservationFrozen   = "reservation_frozen"
	CodeReservationNotFound = "reservation_not_found"
	CodeInvalidURL          = "invalid_url"
	CodeQuotaExceeded       = "quota_exceeded"
	CodeFeatureDisabled     = "feature_disabled"
)

// addressInUseNotice is printed once when the client starts waiting for a live session to release the address.
const addressInUseNotice = "The address is in use by another session; waiting for it to be released…\n"

const createAttemptTimeout = 15 * time.Second

// CreateRequest describes one tunnel creation call, including the optional
// reserved address the tunnel must serve.
type CreateRequest struct {
	ServerURL string
	LocalAddr string
	Protocol  string
	UserID    string
	// URL is the reserved address (label.<domain>, tcp://host:port or udp://host:port). Empty means an ordinary tunnel.
	URL    string
	Client *http.Client
	Bearer string
	CSRF   string
}

// InUseRetry bounds how long creation waits for a live session to release a reserved address.
type InUseRetry struct {
	// Limit is the total time spent waiting before the in-use error is returned.
	Limit time.Duration
	// Initial is the first pause between attempts; it doubles up to Max.
	Initial time.Duration
	Max     time.Duration
}

// DefaultInUseRetry waits up to 120 seconds, which covers the server noticing a crashed client
// (about 60 to 120 seconds), pausing 2 seconds at first and at most 10 seconds between attempts.
func DefaultInUseRetry() InUseRetry {
	return InUseRetry{Limit: 120 * time.Second, Initial: 2 * time.Second, Max: 10 * time.Second}
}

// IsAddressInUse reports whether err is the server's address_in_use conflict.
func IsAddressInUse(err error) bool {
	var createErr *TunnelCreateError
	return errors.As(err, &createErr) && createErr.Status == http.StatusConflict && createErr.Code == CodeAddressInUse
}

// CreateTunnelWithRetry creates a tunnel and, when the reserved address is still held by another
// session, retries until retry.Limit has elapsed. It retries only address_in_use; every other error
// is returned at once. out receives a single waiting notice on the first conflict.
func CreateTunnelWithRetry(ctx context.Context, req *CreateRequest, retry InUseRetry, out Output) (*CreatedTunnel, error) {
	if out == nil {
		out = StdOutput{}
	}
	deadline := time.Now().Add(retry.Limit)
	pause := retry.Initial
	announced := false
	for {
		created, err := createOnce(ctx, req)
		if err == nil || !IsAddressInUse(err) {
			return created, err
		}
		if !time.Now().Add(pause).Before(deadline) {
			return nil, err
		}
		if !announced {
			out.Printf("%s", addressInUseNotice)
			announced = true
		}
		if waitErr := sleepContext(ctx, pause); waitErr != nil {
			return nil, waitErr
		}
		pause = min(pause*2, retry.Max)
	}
}

func createOnce(ctx context.Context, req *CreateRequest) (*CreatedTunnel, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, createAttemptTimeout)
	defer cancel()
	body := tunnelCreationBody(req.LocalAddr, req.Protocol, req.UserID)
	body.URL = req.URL
	return createTunnelRequest(attemptCtx, req.ServerURL+"/api/tunnels", requestAuth{client: req.Client, bearer: req.Bearer, csrf: req.CSRF}, body)
}

func sleepContext(ctx context.Context, pause time.Duration) error {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
