// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package serverorigin

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseOrigin(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"https://Example.com:443/", "https://example.com"},
		{"https://Example.com.:8443/", "https://example.com:8443"},
		{"https://[2001:0db8::1]:443/", "https://[2001:db8::1]"},
		{"https://[2001:0db8::1]:8443", "https://[2001:db8::1]:8443"},
		{"https://example.com:65535", "https://example.com:65535"},
		{"http://Server:8080/", "http://server:8080"},
		{"http://My_Service:8080/", "http://my_service:8080"},
		{"http://192.168.0.120:8443", "http://192.168.0.120:8443"},
		{"http://Public.Example:80/", "http://public.example"},
		{"http://[2001:db8::1]:8443", "http://[2001:db8::1]:8443"},
		{"http://localhost:80", "http://localhost"},
		{"http://[::1]:80", "http://[::1]"},
	} {
		got, err := Parse(tt.input)
		require.NoError(t, err, "%s", tt.input)
		require.Equal(t, tt.want, got)
	}
	for _, value := range []string{
		"https://", "https://:443", "https://abc..example", "https://-abc.example", "https://abc-.example",
		"https://" + strings.Repeat("a", 64), "http://[192.168.10.1]", "http://localhost:", "https://localhost:0",
		"https://localhost:65536", "https://localhost%%", "https://localhost?", "https://localhost/alternate",
		"https://localhost\\name", "https://someone@localhost", "https://localhost\n", "https:localhost",
		"https://Key.example", "https://café.example", "https://my_service.example", "https://example.com..",
	} {
		_, err := Parse(value)
		require.ErrorIs(t, err, errInvalidOrigin, "%s", value)
	}
}

func TestIsLocalServerHost(t *testing.T) {
	tests := map[string]bool{
		"localhost":                        true,
		"LOCALHOST":                        true,
		"localhost.":                       true,
		"fortunnels.localhost":             true,
		"admin.fortunnels.localhost":       true,
		"127.0.0.1":                        true,
		"::1":                              true,
		"server":                           true,
		"postgres":                         true,
		"staging.fortunnels.ru":            false,
		"fortunnels.localhost.example.com": false,
		"127.0.0.2":                        false,
		"2001:db8::1":                      false,
		"fe80::1%eth0":                     false,
		"10.0.0.5":                         false,
	}
	for host, want := range tests {
		require.Equal(t, want, IsLocalHost(host), "IsLocalHost(%q)", host)
	}
}

func TestEqualOrigins(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"https://Example.com:443", "https://example.com/any-path", true},
		{"https://example.com.", "https://example.com/any-path", true},
		{"https://example.com.:8443", "https://example.com", false},
		{"http://[::1]:80", "http://[0:0:0:0:0:0:0:1]/", true},
		{"https://example.com", "http://example.com:443", false},
		{"https://example.com:8443", "https://example.com", false},
		{"https://first.example", "https://second.example", false},
		{"https://invalid:port", "https://invalid:port", false},
		{"https://key.example", "https://Key.example", false},
		{"https://Key.example", "https://Key.example", false},
	} {
		require.Equal(t, tt.want, Equal(tt.a, tt.b), "%s and %s", tt.a, tt.b)
	}
}

func TestCheckRedirect(t *testing.T) {
	original, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://service.example/start", http.NoBody)
	require.NoError(t, err)
	same, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://SERVICE.EXAMPLE.:443/next", http.NoBody)
	require.NoError(t, err)
	other, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://service.example:9999/next", http.NoBody)
	require.NoError(t, err)
	require.NoError(t, CheckRedirect(same, []*http.Request{original}))
	require.ErrorIs(t, CheckRedirect(other, []*http.Request{original}), errRedirectOrigin)
	via := make([]*http.Request, 10)
	via[0] = original
	require.ErrorIs(t, CheckRedirect(same, via), errRedirectLimit)
}

func TestCheckRedirectRejectsNonASCIIHostname(t *testing.T) {
	original, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://key.example/start", http.NoBody)
	require.NoError(t, err)
	destination, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://Key.example/next", http.NoBody)
	require.NoError(t, err)
	require.ErrorIs(t, CheckRedirect(destination, []*http.Request{original}), errRedirectOrigin)
}

func TestRedactRedirectError(t *testing.T) {
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://service.example/start", http.NoBody)
	require.NoError(t, err)
	for _, tt := range []struct {
		location string
		want     error
	}{
		{"https://alternate.example/fixture-path", errRedirectOrigin},
		{"https://[fixture-private/next", errRedirectURL},
		{"/start", errRedirectLimit},
	} {
		client := &http.Client{CheckRedirect: CheckRedirect, Transport: redirectFixture(tt.location)}
		_, err := client.Do(request)
		require.Equal(t, tt.want, RedactRedirectError(err, true))
	}
}

type redirectFixture string

func (f redirectFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusFound, Request: req, Header: http.Header{"Location": []string{string(f)}}, Body: http.NoBody}, nil
}
