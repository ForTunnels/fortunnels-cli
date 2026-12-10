// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServerSelection(t *testing.T) {
	t.Run("rejected_components", testRejectedServerComponents)
	t.Run("profile_validation", testInvalidServerProfiles)
	t.Run("precedence", testServerPrecedence)
	t.Run("ambient_sources", testAmbientServerCredentials)
	t.Run("without_user_config_directory", func(t *testing.T) {
		isolatedServerProfile(t, "")
		for _, name := range []string{envConfigPath, "HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA"} {
			t.Setenv(name, "")
		}
		cfg, err := testParseWithArgs(t, []string{"client", "8000"})
		require.NoError(t, err)
		require.Equal(t, defaultServerURL, cfg.ServerURL)
	})
}

func testRejectedServerComponents(t *testing.T) {
	isolatedServerProfile(t, "")
	for _, value := range []string{
		"", " ", "//localhost", "https:localhost", "ftp://localhost", "https://:443",
		"https://localhost:", "https://localhost:0", "https://localhost:65536", "https://localhost:-443",
		"https://[localhost]:443", "https://::1", "https://[::1", "https://[::1]extra:443",
		"https://localhost/private-fixture", "https://localhost/%2fprivate-fixture", "https://localhost?",
		"https://localhost#", "https://localhost?private-fixture", "https://localhost#private-fixture",
		"https://private-fixture@localhost", "https://localhost\nprivate-fixture",
		"https://Key.example",
	} {
		cfg, err := testParseWithArgs(t, []string{"client", "--server=" + value})
		require.Nil(t, cfg, "origin %q", value)
		require.True(t, IsServerSelectionError(err), "origin %q: %v", value, err)
		require.NotContains(t, err.Error(), "private-fixture")
	}
}

func testInvalidServerProfiles(t *testing.T) {
	for _, content := range []string{
		"agent: [private-fixture", "version: private-fixture", "version: 2\nagent: {server_url: 'https://localhost'}\n",
		"version: 3\nagent: {server_url: null}\n", "version: 3\nagent: {server_url: 42}\n",
		"version: 3\nagent: {server_url: ''}\n", "version: 3\nagent: {server_url: ' '}\n",
		"version: 3\nagent: {server_url: 'https://private-fixture@localhost'}\n",
		"version: 3\nagent: {server_url: https://localhost}\n---\nagent: {server_url: https://other.example}\n",
		"version: 3\nagent: {server_url: https://localhost}\n---\nagent: [private-fixture\n",
	} {
		path := isolatedServerProfile(t, content)
		cfg, err := testParseWithArgs(t, []string{"client", "--server=https://localhost", "--token-file", path + ".missing"})
		require.Nil(t, cfg)
		require.True(t, IsServerSelectionError(err), "%v", err)
		require.NotContains(t, err.Error(), "private-fixture")
		require.Error(t, SaveAuthtoken(path, "replacement"))
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, content, string(got))
	}
	path := isolatedServerProfile(t, "")
	require.NoError(t, os.Mkdir(path, 0o700))
	_, err := testParseWithArgs(t, []string{"client", "--server=https://localhost"})
	require.True(t, IsServerSelectionError(err))
	_, err = testParseWithArgs(t, []string{"client", "--help"})
	require.ErrorIs(t, err, flag.ErrHelp)
}

func testServerPrecedence(t *testing.T) {
	for _, tt := range []struct {
		name, content, want string
		args                []string
	}{
		{name: "omitted", want: defaultServerURL, args: []string{"--", "8000"}},
		{name: "compose", want: "http://my_service:8080", args: []string{"8000", "-server", "http://my_service:8080/"}},
		{name: "compose profile", content: "version: 3\nagent: {server_url: 'http://my_service:8080'}", want: "http://my_service:8080", args: []string{"8000"}},
		{name: "LAN flag", want: "http://192.168.0.120:8443", args: []string{"--server", "http://192.168.0.120:8443", "8000"}},
		{name: "HTTP profile", content: "version: 3\nagent: {server_url: 'http://Public.Example:80/'}", want: "http://public.example", args: []string{"8000"}},
		{name: "IPv6", want: "http://[::1]:8080", args: []string{"--server=http://[0:0:0:0:0:0:0:1]:08080", "8000"}},
		{name: "profile", content: "version: 3\nagent: {server_url: 'https://Example.COM.:443/'}", want: "https://example.com", args: []string{"8000"}},
		{name: "override", content: "version: 3\nagent: {server_url: 'https://profile.example'}", want: "https://override.example", args: []string{"--server", "https://override.example", "8000"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := isolatedServerProfile(t, tt.content)
			cfg, err := testParseWithArgs(t, append([]string{"client"}, tt.args...))
			require.NoError(t, err)
			require.Equal(t, tt.want, cfg.ServerURL)
			require.Equal(t, "localhost:8000", cfg.TargetAddr)
			if tt.content != "" {
				fc, err := LoadFileConfig(path)
				require.NoError(t, err)
				require.NoError(t, ValidateFileConfig(fc))
			}
		})
	}
}

func testAmbientServerCredentials(t *testing.T) {
	for _, tt := range []struct {
		variable string
		args     []string
		allowed  []string
	}{
		{variable: "FORTUNNELS_TOKEN", allowed: []string{"--login", "user", "--pass", "explicit"}},
		{variable: "FORTUNNELS_PASSWORD", args: []string{"--login", "user"}, allowed: []string{"--token", "explicit"}},
		{variable: "FORTUNNELS_DP_AUTH_TOKEN", allowed: []string{"--dp-auth-token", "explicit"}},
		{variable: "FORTUNNELS_DP_AUTH_SECRET", allowed: []string{"--dp-auth-token", "explicit"}},
		{variable: "FORTUNNELS_PSK", args: []string{"--encrypt"}, allowed: []string{"--psk", "explicit"}},
	} {
		t.Run(tt.variable, func(t *testing.T) {
			isolatedServerProfile(t, "version: 3\nagent: {server_url: 'https://profile.example'}")
			t.Setenv(tt.variable, "ambient-fixture")
			args := append([]string{"client"}, tt.args...)
			_, err := testParseWithArgs(t, args)
			require.ErrorIs(t, err, errAmbientServerCredential)
			require.ErrorContains(t, err, tt.variable)
			require.NotContains(t, err.Error(), "ambient-fixture")
			_, err = testParseWithArgs(t, append(args, tt.allowed...))
			require.NoError(t, err)
			_, err = testParseWithArgs(t, append(args, "--server=https://profile.example"))
			require.NoError(t, err)
		})
	}
}

func isolatedServerProfile(t *testing.T, content string) string {
	t.Helper()
	for _, name := range []string{"FORTUNNELS_TOKEN", "FORTUNNELS_PASSWORD", "FORTUNNELS_DP_AUTH_TOKEN", "FORTUNNELS_DP_AUTH_SECRET", "FORTUNNELS_PSK"} {
		t.Setenv(name, "")
	}
	path := filepath.Join(t.TempDir(), "fortunnels.yml")
	t.Setenv(envConfigPath, path)
	if content != "" {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return path
}
