// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/support"
)

func TestParsePort(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"port only", "8000", "8000"},
		{"port with colon", ":9000", "9000"},
		{"invalid port", "abc", ""},
		{"empty", "", ""},
		{"host:port", "127.0.0.1:8080", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := support.ParsePort(tt.input)
			if result != tt.expected {
				t.Errorf("ParsePort(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestLooksLikeHostPort(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"valid host:port", "127.0.0.1:8080", true},
		{"valid localhost:port", "localhost:3000", true},
		{"port only", "8000", false},
		{"port with colon", ":8000", false},
		{"no port", "localhost", false},
		{"empty", "", false},
		{"invalid", "bad:value", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := support.LooksLikeHostPort(tt.input)
			if result != tt.expected {
				t.Errorf("LooksLikeHostPort(%q) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}

func TestSetDefaultServerURL(t *testing.T) {
	original := defaultServerURL
	defer func() {
		defaultServerURL = original
	}()

	SetDefaultServerURL("https://example.com")
	if defaultServerURL != "https://example.com" {
		t.Errorf("SetDefaultServerURL() did not set defaultServerURL")
	}

	SetDefaultServerURL("")
	if defaultServerURL != "https://example.com" {
		t.Errorf("SetDefaultServerURL() should not set empty string")
	}

	SetDefaultServerURL("   ")
	if defaultServerURL != "https://example.com" {
		t.Errorf("SetDefaultServerURL() should not set whitespace-only string")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()
	assert.Equal(t, "https://fortunnels.ru", cfg.ServerURL)
	if cfg.Protocol != protoHTTP {
		t.Errorf("defaultConfig() Protocol = %q, want %q", cfg.Protocol, protoHTTP)
	}
	if cfg.DataPlane != "ws" {
		t.Errorf("defaultConfig() DataPlane = %q, want ws", cfg.DataPlane)
	}
	if cfg.UserID != "default" {
		t.Errorf("defaultConfig() UserID = %q, want default", cfg.UserID)
	}
	if cfg.PSK != "" {
		t.Errorf("defaultConfig() PSK should be empty, got %q", cfg.PSK)
	}
	// TCP default mode: expose-local (serve-incoming)
}

func TestDefaultConfigIgnoresRuntimeServerEnvironment(t *testing.T) {
	original := defaultServerURL
	t.Cleanup(func() { defaultServerURL = original })
	defaultServerURL = "https://fortunnels.ru"
	t.Setenv("FORTUNNELS_SERVER_URL", "https://custom.example.com")

	assert.Equal(t, "https://fortunnels.ru", defaultConfig().ServerURL)
}

func TestProcessPositionalArgs_NumericPortUsesEffectiveProtocol(t *testing.T) {
	tests := []struct {
		name                 string
		args                 []string
		initialProtocol      string
		protocolFlagProvided bool
		wantProtocol         string
		wantTarget           string
	}{
		{
			name:            "default http uses localhost",
			args:            []string{"5433"},
			initialProtocol: protoHTTP,
			wantProtocol:    protoHTTP,
			wantTarget:      "localhost:5433",
		},
		{
			name:            "https uses localhost",
			args:            []string{"https", "5433"},
			initialProtocol: protoHTTP,
			wantProtocol:    protoHTTPS,
			wantTarget:      "localhost:5433",
		},
		{
			name:            "tcp uses localhost",
			args:            []string{"tcp", "5433"},
			initialProtocol: protoHTTP,
			wantProtocol:    protoTCP,
			wantTarget:      "localhost:5433",
		},
		{
			name:            "udp uses IPv4 loopback",
			args:            []string{"udp", "5433"},
			initialProtocol: protoHTTP,
			wantProtocol:    protoUDP,
			wantTarget:      "127.0.0.1:5433",
		},
		{
			name:                 "protocol flag wins over positional protocol",
			args:                 []string{"tcp", "5433"},
			initialProtocol:      "UDP",
			protocolFlagProvided: true,
			wantProtocol:         "UDP",
			wantTarget:           "127.0.0.1:5433",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			protocol := tt.initialProtocol
			targetAddr := ""
			selection := TunnelSelection{Protocol: protocol, TargetAddr: targetAddr}
			require.NoError(t, selection.applyCreationPositionals(tt.args, false, tt.protocolFlagProvided))
			protocol, targetAddr = selection.Protocol, selection.TargetAddr
			assert.Equal(t, tt.wantProtocol, protocol)
			assert.Equal(t, tt.wantTarget, targetAddr)
		})
	}
}

func TestValidatePositionalArgs(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantErr     bool
		errContains string // when wantErr: expected substring in validatePositionalArgs error
	}{
		{"empty", nil, false, ""},
		{"single port", []string{"8000"}, false, ""},
		{"protocol then port", []string{"tcp", "5433"}, false, ""},
		{"protocol then host:port", []string{"http", "127.0.0.1:8080"}, false, ""},
		{"port then protocol swapped", []string{"5433", "tcp"}, true, "invalid argument order"},
		{"host:port then protocol swapped", []string{"127.0.0.1:8080", "http"}, true, "invalid argument order"},
		{"three positionals", []string{"tcp", "5433", "extra"}, true, "too many positional"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePositionalArgs(tt.args)
			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.errContains)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// testParseWithArgs runs Parse() with synthetic argv by replacing os.Args and flag.CommandLine
// (Parse also invokes normalizeArgs()). Do not use t.Parallel() in tests that call this helper:
// parallel subtests would race on those process-global values.
func testParseWithArgs(t *testing.T, args []string) (*Config, error) {
	t.Helper()
	oldArgs := os.Args
	oldFlag := flag.CommandLine
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldFlag
	})
	flag.CommandLine = flag.NewFlagSet("client", flag.ContinueOnError)
	os.Args = args
	return Parse()
}

func TestParse_RejectsSwappedPositionalArgs(t *testing.T) {
	_, err := testParseWithArgs(t, []string{"client", "5433", "tcp"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "invalid argument order")
}

func TestParse_RejectsInvalidCreationPositionals(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"htp", "8000"}, "unsupported protocol"},
		{[]string{"--protocol=http", "htp", "8000"}, "unsupported protocol"},
		{[]string{"htp"}, "invalid target address"},
		{[]string{"http", "localhost"}, "invalid target address"},
		{[]string{"tcp", ":0"}, "invalid port"},
		{[]string{"https", "65536"}, "invalid port"},
		{[]string{"udp", "localhost:65536"}, "invalid port"},
		{[]string{"http", "localhost:no-port"}, "invalid port"},
		{[]string{"http", "https://localhost:8000"}, "invalid target address"},
		{[]string{"http", "bad host:8000"}, "invalid target address"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			_, err := testParseWithArgs(t, append([]string{"client"}, tc.args...))
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestParse_LocalFlagSkipsPositionalTargetValidation(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--local=localhost:9000", "tcp", "bad"})
	require.NoError(t, err)
	assert.Equal(t, protoTCP, cfg.Protocol)
	assert.Equal(t, "localhost:9000", cfg.TargetAddr)
}

func TestParse_LoneProtocolWordSelectsProtocolOnly(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--local=localhost:9000", "tcp"})
	require.NoError(t, err)
	assert.Equal(t, protoTCP, cfg.Protocol)
	assert.Equal(t, "localhost:9000", cfg.TargetAddr)
}

func TestParse_AcceptsProtocolThenPort(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "tcp", "5433"})
	require.NoError(t, err)
	assert.Equal(t, protoTCP, cfg.Protocol)
	assert.Equal(t, "localhost:5433", cfg.TargetAddr)
}

func TestParse_NumericPortUsesProtocolFlagRegardlessOfArgumentOrder(t *testing.T) {
	for _, args := range [][]string{
		{"client", "--protocol", "udp", "5433"},
		{"client", "5433", "--protocol", "udp"},
		{"client", "tcp", "5433", "--protocol", "udp"},
	} {
		cfg, err := testParseWithArgs(t, args)
		require.NoError(t, err)
		assert.Equal(t, protoUDP, cfg.Protocol)
		assert.Equal(t, "127.0.0.1:5433", cfg.TargetAddr)
	}
}

func TestParse_ExplicitTargetIsUnchanged(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--protocol", "tcp", "[::1]:5433"})
	require.NoError(t, err)
	assert.Equal(t, protoTCP, cfg.Protocol)
	assert.Equal(t, "[::1]:5433", cfg.TargetAddr)
}

func TestParseRejectsRemovedEndpointFlags(t *testing.T) {
	for _, args := range [][]string{
		{"client", "-server", "https://example.com"},
		{"client", "--server", "https://example.com"},
		{"client", "--allow-insecure-http"},
	} {
		_, err := testParseWithArgs(t, args)
		require.Error(t, err)
		assert.ErrorContains(t, err, "flag provided but not defined")
	}
}

func TestParse_RejectsTooManyPositionals(t *testing.T) {
	_, err := testParseWithArgs(t, []string{"client", "tcp", "5433", "extra"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "too many positional")
}

func TestParse_BooleanFlagDoesNotConsumePositional(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--encrypt", "127.0.0.1:9000"})
	require.NoError(t, err)
	assert.True(t, cfg.Encrypt)
	assert.Equal(t, "127.0.0.1:9000", cfg.TargetAddr)
	cfg, err = testParseWithArgs(t, []string{"client", "--encrypt-require-v2", "127.0.0.1:9000"})
	require.NoError(t, err)
	require.True(t, cfg.EncryptRequireV2)
	require.Equal(t, "127.0.0.1:9000", cfg.TargetAddr)
}

func TestParse_EncryptRequireV2Flag(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--encrypt", "--encrypt-require-v2", "--psk", "0123456789abcdef0123456789abcdef"})
	require.NoError(t, err)
	require.True(t, cfg.EncryptRequireV2)
	require.True(t, cfg.EncryptionSettings().RequireV2)
}

func TestParse_BackoffFlagsReachReconnectBackoff(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{"client", "--backoff-initial", "3", "--backoff-max", "45", "tcp", "5433"})
	require.NoError(t, err)
	assert.Equal(t, ReconnectBackoff{Initial: 3 * time.Second, Max: 45 * time.Second}, cfg.ReconnectBackoff())
}

func TestApplySecretSourcesFromEnv(t *testing.T) {
	t.Setenv("FORTUNNELS_TOKEN", "env-token")
	t.Setenv("FORTUNNELS_PASSWORD", "env-password")
	t.Setenv("FORTUNNELS_PSK", "env-psk")

	cfg := &Config{}
	if err := applySecretSources(cfg); err != nil {
		require.NoError(t, err, "applySecretSources() unexpected error: %v")
	}
	if cfg.Token != "env-token" {
		t.Fatalf("Token = %q, want %q", cfg.Token, "env-token")
	}
	if cfg.Password != "env-password" {
		t.Fatalf("Password = %q, want %q", cfg.Password, "env-password")
	}
	if cfg.PSK != "env-psk" {
		t.Fatalf("PSK = %q, want %q", cfg.PSK, "env-psk")
	}
}

func TestApplySecretSourcesFilePrecedence(t *testing.T) {
	t.Setenv("FORTUNNELS_TOKEN", "env-token")

	f, err := os.CreateTemp(t.TempDir(), "token")
	require.NoError(t, err, "CreateTemp(): %v")
	defer os.Remove(f.Name())
	if _, err := f.WriteString("file-token"); err != nil {
		require.NoError(t, err, "WriteString(): %v")
	}
	if err := f.Close(); err != nil {
		require.NoError(t, err, "Close(): %v")
	}

	cfg := &Config{TokenFile: f.Name()}
	if err := applySecretSources(cfg); err != nil {
		require.NoError(t, err, "applySecretSources() unexpected error: %v")
	}
	if cfg.Token != "file-token" {
		t.Fatalf("Token = %q, want %q", cfg.Token, "file-token")
	}
}

func TestApplySecretSourcesStdinConflict(t *testing.T) {
	cfg := &Config{
		TokenFromStdin:  true,
		EncryptionFlags: EncryptionFlags{PSKFromStdin: true},
	}
	if err := applySecretSources(cfg); err == nil {
		t.Fatalf("applySecretSources() expected error for multiple stdin flags")
	}
}

func TestParse_DoubleDashEndsFlags(t *testing.T) {
	for _, args := range [][]string{
		{"client", "--", "tcp", "5433"},
		{"client", "--watch", "--", "tcp", "5433"},
		{"client", "--backoff-max", "45", "--", "tcp", "5433"},
	} {
		cfg, err := testParseWithArgs(t, args)
		require.NoError(t, err, "args %v", args)
		assert.Equal(t, protoTCP, cfg.Protocol, "args %v", args)
		assert.Equal(t, "localhost:5433", cfg.TargetAddr, "args %v", args)
	}
}

func TestParse_NormalizesDataPlane(t *testing.T) {
	cfg, err := testParseWithArgs(t, []string{
		"client", "--dp", " QUIC ", "--udp-listen", ":5353", "--udp-dst", "127.0.0.1:53", "--protocol", "udp",
	})
	require.NoError(t, err)
	assert.Equal(t, "quic", cfg.DataPlane)
}
