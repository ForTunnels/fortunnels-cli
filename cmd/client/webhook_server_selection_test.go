// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bytes"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/webhookapi"
)

const webhookEventsPath = "/api/v1/webhook-test/events"

var webhookListArgs = []string{"events", "list", "--endpoint", "ep-1"}

func TestWebhookInvocation(t *testing.T) {
	for _, tt := range []struct {
		name       string
		args, want []string
	}{
		{name: "empty"},
		{name: "tunnel", args: []string{"--server", "http://server:8080", "http", "8000"}},
		{name: "another flag", args: []string{"--token", "webhook"}},
		{name: "command first", args: []string{"webhook", "send"}, want: []string{"send"}},
		{
			name: "single command", args: []string{"--server=http://server:8080", "webhook", "send", "--endpoint", "ep-1"},
			want: []string{"send", "--server=http://server:8080", "--endpoint", "ep-1"},
		},
		{
			name: "nested command", args: []string{"--server", "http://server:8080", "webhook", "mock", "list", "--endpoint", "ep-1"},
			want: []string{"mock", "list", "--server=http://server:8080", "--endpoint", "ep-1"},
		},
		{
			name: "missing nested command", args: []string{"--server", "http://server:8080", "webhook", "events"},
			want: []string{"events"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := webhookInvocation(tt.args)
			require.Equal(t, tt.want != nil, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestWebhookServerFlagHelp(t *testing.T) {
	fs := flag.NewFlagSet("webhook events list", flag.ContinueOnError)
	var output bytes.Buffer
	fs.SetOutput(&output)
	var common webhookFlags
	common.register(fs)
	require.ErrorIs(t, fs.Parse([]string{"--help"}), flag.ErrHelp)
	require.Contains(t, output.String(), "-server string")
	require.NotContains(t, output.String(), "-api-url")
}

func TestWebhookOriginSelection(t *testing.T) {
	t.Run("sources", testWebhookServerSources)
	t.Run("ambient_profile", func(t *testing.T) {
		fixture := newWebhookOriginFixture(t)
		isolateWebhookProfile(t, webhookProfile(fixture.server.URL))
		t.Setenv(envWebhookToken, "test-ambient-api-token")
		code, out, errOut := captureCLI(t, webhookListArgs...)
		require.Equal(t, exitError, code)
		require.Contains(t, errOut, "use --api-token or repeat --server")
		require.NotContains(t, out+errOut, "test-ambient-api-token")
		require.Empty(t, fixture.requests)

		t.Setenv(envWebhookToken, "")
		code, out, errOut = captureCLI(t, webhookListArgs...)
		require.Equal(t, exitError, code)
		require.Contains(t, errOut, "no API token")
		require.NotContains(t, out+errOut, "ft_account_fixture")
		require.Empty(t, fixture.requests)
	})
	t.Run("invalid_configuration", testWebhookInvalidSelection)
	t.Run("default", testWebhookHostedFallback)
	t.Run("redirect", testWebhookRedirectDecision)
	t.Run("leaf_commands", testWebhookServerOnEveryLeaf)
}

func testWebhookServerSources(t *testing.T) {
	profile := newWebhookOriginFixture(t)
	dedicated := newWebhookOriginFixture(t)
	for _, row := range []struct {
		name, yaml, environment, prefix, token string
		args                                   []string
		selected, other                        *webhookOriginFixture
	}{
		{
			name: "profile with separate token", yaml: webhookProfile(profile.server.URL), token: "profile-test-api-token", selected: profile, other: dedicated,
			args: []string{"--api-token", "profile-test-api-token"},
		},
		{
			name: "dedicated environment wins", yaml: webhookProfile(profile.server.URL), environment: dedicated.server.URL + "/ci/",
			prefix: "/ci", token: "test-token", selected: dedicated, other: profile,
		},
		{
			name: "dedicated flag skips invalid profile and environment", yaml: "agent: [malformed-profile", environment: "https://:443",
			prefix: "/prefix", token: "test-token", selected: dedicated, other: profile, args: []string{"--api-url", dedicated.server.URL + "/prefix/"},
		},
		{
			name: "explicit server wins and permits ambient token", yaml: webhookProfile(profile.server.URL), environment: profile.server.URL + "/ignored",
			token: "test-token", selected: dedicated, other: profile, args: []string{"--server=" + dedicated.server.URL + "/"},
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			isolateWebhookProfile(t, row.yaml)
			t.Setenv(envAPIURL, row.environment)
			t.Setenv(envWebhookToken, "test-token")
			code, out, errOut := captureCLI(t, append(webhookListArgs, row.args...)...)
			require.Equal(t, exitOK, code, errOut)
			require.NotContains(t, out+errOut, row.token)
			require.Len(t, row.selected.requests, 1)
			require.Equal(t, webhookOriginRequest{row.prefix + webhookEventsPath, "Bearer " + row.token}, <-row.selected.requests)
			require.Empty(t, row.selected.requests)
			require.Empty(t, row.other.requests)
		})
	}
}

func testWebhookInvalidSelection(t *testing.T) {
	fixture := newWebhookOriginFixture(t)
	for _, tt := range []struct {
		args           []string
		profile, error string
	}{
		{args: []string{"--server=" + fixture.server.URL, "--api-url="}, profile: webhookProfile(fixture.server.URL), error: "use either --api-url or --server"},
		{args: []string{"--server="}, profile: webhookProfile(fixture.server.URL), error: "invalid configured server URL"},
		{args: []string{"--server=" + fixture.server.URL + "?private-marker"}, error: "invalid configured server URL"},
		{profile: "version: 3\nagent: {server_url: null}", error: "agent.server_url"},
		{profile: "agent: [private-marker", error: "could not parse fortunnels.yml"},
	} {
		isolateWebhookProfile(t, tt.profile)
		t.Setenv(envWebhookToken, "test-api-token")
		code, out, errOut := captureCLI(t, append(webhookListArgs, tt.args...)...)
		require.Equal(t, exitError, code)
		require.Contains(t, errOut, tt.error)
		require.NotContains(t, out+errOut, "private-marker")
		require.NotContains(t, out+errOut, "test-api-token")
		require.Empty(t, fixture.requests)
	}
}

func testWebhookHostedFallback(t *testing.T) {
	for _, tt := range []struct {
		name, profile string
		args          []string
	}{
		{name: "linker tunnel origin is independent"},
		{name: "equivalent hosted profile permits ambient token", profile: webhookProfile("https://FORTUNNELS.RU:443/")},
		{name: "explicit empty dedicated URL uses hosted default", profile: "agent: [invalid", args: []string{"--api-url="}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolateWebhookProfile(t, tt.profile)
			t.Setenv(envWebhookToken, "test-token")
			requests := installWebhookTransport(t, http.StatusOK, "")
			code, _, errOut := captureCLI(t, append(webhookListArgs, tt.args...)...)
			require.Equal(t, exitOK, code, errOut)
			require.Len(t, *requests, 1)
			require.Equal(t, webhookapi.DefaultBaseURL+webhookEventsPath+"?endpoint_id=ep-1&limit=50", (*requests)[0])
		})
	}
}

func testWebhookRedirectDecision(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, location := range []string{"https://service.example:9999/private-marker", ""} {
			isolateWebhookProfile(t, "")
			requests := installWebhookTransport(t, status, location)
			code, out, errOut := captureCLI(t, "events", "list", "--endpoint", "ep-1", "--server=https://service.example:8888", "--api-token=test-token")
			require.Equal(t, exitError, code)
			require.Len(t, *requests, 1)
			if location != "" {
				require.Contains(t, errOut, "outside the configured server origin")
				require.NotContains(t, errOut, "private-marker")
			} else {
				require.Contains(t, errOut, "api error: HTTP")
			}
			require.Empty(t, out)
		}
	}
}

func testWebhookServerOnEveryLeaf(t *testing.T) {
	isolateWebhookProfile(t, "")
	t.Setenv(envWebhookToken, "test-token")
	server := newWebhookTestEnv(t, &webhookTestServer{})
	for _, args := range [][]string{
		{"send"},
		{"events", "list"},
		{"wait"},
		{"assert", "--assert-status", "201"},
		{"clear", "--dry-run"},
		{"mock", "create"},
		{"mock", "list"},
		{"mock", "update", "--rule", "rule-1"},
		{"mock", "delete", "--rule", "rule-1"},
	} {
		args = append(args, "--endpoint", "ep-1", "--server", server)
		code, _, errOut := captureCLI(t, args...)
		require.Equal(t, exitOK, code, "leaf %v: %s", args, errOut)
	}
}

type webhookOriginRequest struct {
	path, bearer string
}

type webhookOriginFixture struct {
	server   *httptest.Server
	requests chan webhookOriginRequest
}

func newWebhookOriginFixture(t *testing.T) *webhookOriginFixture {
	t.Helper()
	fixture := &webhookOriginFixture{requests: make(chan webhookOriginRequest, 8)}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.requests <- webhookOriginRequest{r.URL.Path, r.Header.Get("Authorization")}
		writeJSON(w, http.StatusOK, map[string]any{"events": []any{}})
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

func isolateWebhookProfile(t *testing.T, profile string) {
	t.Helper()
	isolateTunnelProfile(t, "https://compiled-tunnel.example:9443", profile)
	t.Setenv(envAPIURL, "")
	t.Setenv(envWebhookToken, "")
}

func webhookProfile(origin string) string {
	return "version: 3\nagent:\n  server_url: " + origin + "\n  authtoken: ft_account_fixture\n"
}

type webhookFixtureTransport struct {
	requests         []string
	status           int
	redirectLocation string
}

func (f *webhookFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.requests = append(f.requests, req.URL.String())
	header := make(http.Header)
	if f.redirectLocation != "" {
		header.Set("Location", f.redirectLocation)
	}
	return &http.Response{StatusCode: f.status, Header: header, Body: io.NopCloser(strings.NewReader(`{"events":[]}`)), Request: req}, nil
}

func installWebhookTransport(t *testing.T, status int, location string) *[]string {
	t.Helper()
	fixture := &webhookFixtureTransport{status: status, redirectLocation: location}
	oldTransport := http.DefaultTransport
	http.DefaultTransport = fixture
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	return &fixture.requests
}
