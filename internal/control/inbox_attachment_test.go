// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

func TestRecovery_AttachUsesOwnerAndOneUseTicket(t *testing.T) {
	t.Run("owned grant", func(t *testing.T) {
		headers := attachInboxWithOwnerCredentials(t)
		require.Equal(t, "session=owner", headers.Get("Cookie"))
		require.Equal(t, "next-ticket", headers.Get(protocolv1.AttachmentHeader))
	})
	t.Run("denials", testInboxAttachmentDenials)
	t.Run("untrusted grants", testInboxAttachmentResponses)
}

func attachInboxWithOwnerCredentials(t *testing.T) http.Header {
	t.Helper()
	var grants atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/api/tunnels/inbox_1/attach", r.URL.RequestURI())
		if grants.Add(1) == 1 {
			assert.Equal(t, "Bearer account", r.Header.Get("Authorization"))
		} else {
			assert.Equal(t, "session=owner", r.Header.Get("Cookie"))
			assert.Equal(t, "csrf", r.Header.Get("X-CSRF-Token"))
		}
		grant := inboxGrantFixture()
		if grants.Load() == 2 {
			grant.AttachmentTicket = "next-ticket"
		}
		if err := json.NewEncoder(w).Encode(grant); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	guest := NewInboxAttachmentClient(server.URL, nil, "", "")
	_, err := guest.Attach(t.Context(), "inbox_1")
	require.ErrorIs(t, err, errAttachOwner)
	require.Zero(t, grants.Load())
	bearer := NewInboxAttachmentClient(server.URL+"/configured/path?forged=query", nil, "account", "")
	grant, err := bearer.Attach(t.Context(), "inbox_1")
	require.NoError(t, err)
	require.Equal(t, "Bearer account", grant.Headers.Get("Authorization"))
	require.Equal(t, "issued-key", grant.Headers.Get("X-Fortunnels-DP-Auth"))
	require.Equal(t, "initial-ticket", grant.Headers.Get(protocolv1.AttachmentHeader))

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	origin, err := url.Parse(server.URL)
	require.NoError(t, err)
	jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "owner", Path: "/"}})
	cookie := NewInboxAttachmentClient(server.URL, &http.Client{Jar: jar}, "", "csrf")
	grant, err = cookie.Attach(t.Context(), "inbox_1")
	require.NoError(t, err)
	return grant.Headers
}

func testInboxAttachmentDenials(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		retry  bool
	}{
		{http.StatusUnauthorized, "unauthorized", false},
		{http.StatusForbidden, "suspended", false},
		{http.StatusNotFound, "missing", false},
		{http.StatusConflict, "tunnel_in_use", true},
		{http.StatusConflict, "tunnel_not_attachable", false},
		{http.StatusConflict, "address_unavailable", false},
		{http.StatusConflict, "untrusted-secret", false},
		{http.StatusTemporaryRedirect, "redirect", false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/api/tunnels/inbox_1/attach", r.URL.Path, "the client must not follow a redirect")
				w.Header().Set("Location", "/collect")
				w.WriteHeader(tc.status)
				if err := json.NewEncoder(w).Encode(protocolv1.APIError{Code: tc.code, Error: "sensitive-body"}); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			client := NewInboxAttachmentClient(server.URL, nil, "private-bearer", "")
			grant, err := client.Attach(t.Context(), "inbox_1")
			require.Nil(t, grant)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "sensitive-body")
			require.NotContains(t, err.Error(), "private-bearer")
			require.NotContains(t, err.Error(), "untrusted-secret")
			require.Equal(t, tc.retry, IsAttachmentRetryable(err))
			if tc.code == "tunnel_in_use" || tc.code == "tunnel_not_attachable" || tc.code == "address_unavailable" {
				var denial *TunnelCreateError
				require.ErrorAs(t, err, &denial)
				require.Equal(t, tc.code, denial.ErrorCode())
			}
		})
	}
}

func testInboxAttachmentResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*protocolv1.TunnelAttachmentResponse)
		extra  string
	}{
		{"wrong ID", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.ID = "other" }, ""},
		{"ordinary", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.Kind = "ordinary" }, ""},
		{"guest", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.IsGuest = true }, ""},
		{"anonymous", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.UserID = 0 }, ""},
		{"target", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.TargetAddr = "http://localhost:9090" }, ""},
		{"missing public URL", func(g *protocolv1.TunnelAttachmentResponse) { g.Tunnel.PublicURL = "" }, ""},
		{"missing credential", func(g *protocolv1.TunnelAttachmentResponse) { g.DPAuth = "" }, ""},
		{"malformed ticket", func(g *protocolv1.TunnelAttachmentResponse) { g.AttachmentTicket = "ticket\nsecret" }, ""},
		{"too large", nil, strings.Repeat(" ", maxTunnelErrorBodyBytes)},
		{"trailing JSON", nil, "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := inboxGrantFixture()
			if tc.change != nil {
				tc.change(&fixture)
			}
			body, err := json.Marshal(fixture)
			require.NoError(t, err)
			grant, err := decodeInboxAttachment(strings.NewReader(string(body)+tc.extra), "inbox_1", http.Header{})
			require.Nil(t, grant)
			require.ErrorIs(t, err, errAttachResponse)
		})
	}
}

func inboxGrantFixture() protocolv1.TunnelAttachmentResponse {
	return protocolv1.TunnelAttachmentResponse{
		Tunnel: protocolv1.Tunnel{
			ID: "inbox_1", Kind: "webhook", UserID: 42, Protocol: "http",
			TargetAddr: "127.0.0.1:3000", PublicURL: "https://inbox.example",
		},
		DPAuth: "issued-key", AttachmentTicket: "initial-ticket",
	}
}
