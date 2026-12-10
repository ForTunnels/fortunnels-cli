// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"net/http"
	"strings"
	"time"

	"github.com/fortunnels/client/internal/serverorigin"
)

// requestAuth carries the account credentials that authenticate control-plane
// API requests: the HTTP client with its cookie jar, a bearer token and a
// CSRF token.
type requestAuth struct {
	client *http.Client
	bearer string
	csrf   string
}

// do sends req with the bearer and CSRF headers that are set. Clients without
// a timeout use a bounded 10-second default.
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
	if client.Timeout <= 0 {
		bounded := *client
		bounded.Timeout = 10 * time.Second
		client = &bounded
	}
	resp, err := client.Do(req)
	return resp, serverorigin.RedactRedirectError(err, client.CheckRedirect != nil)
}
