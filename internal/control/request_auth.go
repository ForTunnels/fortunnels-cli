// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"net/http"
	"strings"
	"time"
)

// requestAuth carries the account credentials that authenticate control-plane
// API requests: the HTTP client with its cookie jar, a bearer token and a
// CSRF token.
type requestAuth struct {
	client *http.Client
	bearer string
	csrf   string
}

// do sends req with the bearer and CSRF headers that are set. A nil client
// falls back to one with a 10-second timeout.
func (a requestAuth) do(req *http.Request) (*http.Response, error) {
	if b := strings.TrimSpace(a.bearer); b != "" {
		req.Header.Set("Authorization", "Bearer "+b)
	}
	if csrf := strings.TrimSpace(a.csrf); csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	client := a.client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return client.Do(req)
}
