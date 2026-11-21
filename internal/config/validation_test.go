// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestValidateProtocolFlag(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		wantErr  bool
	}{
		{"valid http", protoHTTP, false},
		{"valid https", protoHTTPS, false},
		{"valid tcp", protoTCP, false},
		{"valid udp", protoUDP, false},
		{"invalid", "invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateProtocolFlag(tt.protocol)
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "unsupported protocol")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestEnforceEncryptionRequirements(t *testing.T) {
	tests := []struct {
		name    string
		encrypt bool
		psk     string
		wantErr bool
	}{
		{"encrypt with PSK", true, "12345678901234567890123456789012", false},
		{"encrypt without PSK", true, "", true},
		{"encrypt with empty PSK", true, "   ", true},
		{"encrypt with short PSK", true, "short", true},
		{"no encrypt", false, "", false},
		{"no encrypt with PSK", false, "short-key", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				Encrypt: tt.encrypt,
				PSK:     tt.psk,
			}
			err := enforceEncryptionRequirements(cfg)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidate_EncryptRequireV2NeedsEncrypt(t *testing.T) {
	cfg := defaultConfig()
	cfg.EncryptRequireV2 = true
	require.ErrorIs(t, Validate(cfg), errEncryptRequireV2)
	cfg.Encrypt = true
	cfg.PSK = "0123456789abcdef0123456789abcdef"
	require.NoError(t, enforceEncryptionRequirements(cfg))
}

func TestValidateServerURL(t *testing.T) {
	tests := []struct {
		name      string
		serverURL string
		wantErr   bool
	}{
		{"configured https", "https://fortunnels.ru", false},
		{"configured remote https", "https://staging.fortunnels.ru", false},
		{"configured local http for tests", "http://127.0.0.1:8080", false},
		{"configured localhost http for tests", "http://localhost:8080", false},
		{"configured local admin http for tests", "http://admin.localhost:8080", false},
		{"configured IPv6 localhost http for tests", "http://[::1]:8080", false},
		{"configured docker service http for tests", "http://server:8080", false},
		{"remote IPv6 http rejected", "http://[2001:db8::1]:8080", true},
		{"missing protocol", "127.0.0.1:8080", true},
		{"invalid url", "http://", true},
		{"remote http rejected", "http://staging.fortunnels.ru", true},
		{"local-looking remote http rejected", "http://admin.localhost.example.com", true},
		{"unsupported scheme rejected", "ftp://fortunnels.ru", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateServerURL(tt.serverURL)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateTargetAddress(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr bool
	}{
		{"valid", "127.0.0.1:8000", false},
		{"IPv6", "[::1]:8000", false},
		{"IPv6 zone with space", "[fe80::1%Ethernet 2]:8000", false},
		{"malformed IPv6", "[2001:db8::gg]:8000", true},
		{"empty IPv6 zone", "[fe80::1%]:8000", true},
		{"bracketed hostname", "[localhost]:8000", true},
		{"bracketed IPv4", "[127.0.0.1]:8000", true},
		{"hostname with space", "bad host:8000", true},
		{"empty", "", true},
		{"invalid port", "127.0.0.1:0", true},
		{"bad format", "bad", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTargetAddress(tt.addr)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateSuccess(t *testing.T) {
	cfg := defaultConfig()
	cfg.ServerURL = "https://example.com"
	cfg.TargetAddr = "127.0.0.1:8000"
	require.NoError(t, Validate(cfg))
}

func TestValidateKeepaliveIntervals(t *testing.T) {
	tests := []struct {
		name    string
		update  func(*Config)
		wantErr string
	}{
		{name: "defaults"},
		{name: "maximum ping interval", update: func(cfg *Config) { cfg.PingInterval = MaxPingInterval }},
		{
			name: "ping interval above maximum",
			update: func(cfg *Config) {
				cfg.PingInterval = 90 * time.Second
			},
			wantErr: "ping interval",
		},
		{
			name:    "ping timeout must be positive",
			update:  func(cfg *Config) { cfg.PingTimeout = 0 },
			wantErr: "ping timeout",
		},
		{
			name: "smux timeout must exceed interval",
			update: func(cfg *Config) {
				cfg.SmuxTimeout = cfg.SmuxInterval - time.Second
			},
			wantErr: "smux keepalive timeout",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := defaultConfig()
			cfg.ServerURL = "https://example.com"
			cfg.TargetAddr = "127.0.0.1:8000"
			if tt.update != nil {
				tt.update(cfg)
			}
			err := Validate(cfg)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.wantErr)
		})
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
		require.Equal(t, want, isLocalServerHost(host), "isLocalServerHost(%q)", host)
	}
}

func TestValidateTargetAddressIfNeeded_TCPUsesTargetAddr(t *testing.T) {
	cfg := &Config{TunnelSelection: TunnelSelection{Protocol: protoTCP, TargetAddr: "127.0.0.1:5433"}}
	require.NoError(t, validateTargetAddressIfNeeded(cfg))
}

func TestValidateLoginRequiresPassword(t *testing.T) {
	tests := []struct {
		name              string
		login             string
		password          string
		token             string
		tokenFlagProvided bool
		wantErr           bool
	}{
		{
			name:     "login without password fails",
			login:    "user",
			password: "",
			token:    "",
			wantErr:  true,
		},
		{
			name:     "login with password passes",
			login:    "user",
			password: "secret",
			token:    "",
			wantErr:  false,
		},
		{
			name:              "explicit token flag skips login password requirement",
			login:             "user",
			password:          "",
			token:             "bearer-token",
			tokenFlagProvided: true,
			wantErr:           false,
		},
		{
			name:     "config token without flag still requires password with login",
			login:    "user",
			password: "",
			token:    "bearer-token",
			wantErr:  true,
		},
		{
			name:     "no login passes",
			login:    "",
			password: "",
			token:    "",
			wantErr:  false,
		},
		{
			name:     "login with whitespace-only password fails",
			login:    "user",
			password: "   ",
			token:    "",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{
				Login:             tt.login,
				Password:          tt.password,
				Token:             tt.token,
				TokenFlagProvided: tt.tokenFlagProvided,
			}
			err := validateLoginPasswordPair(cfg)
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), "password",
					"error should mention password, got: %s", err.Error())
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateRejectsUnknownDataPlaneTransport(t *testing.T) {
	for plane, wantErr := range map[string]bool{
		"": false, "ws": false,
		"quik": true, "tcp": true,
	} {
		cfg := defaultConfig()
		cfg.ServerURL = "https://example.com"
		cfg.TargetAddr = "127.0.0.1:8000"
		cfg.DataPlane = plane
		err := Validate(cfg)
		if !wantErr {
			require.NoError(t, err, "data plane %q", plane)
			continue
		}
		require.ErrorIs(t, err, errUnknownDataPlane, "data plane %q", plane)
	}
}

func TestValidateRestrictsQUICAndDTLSToReverseUDP(t *testing.T) {
	for _, plane := range []string{" quic ", "DTLS"} {
		for _, protocol := range []string{protoHTTP, protoHTTPS, protoTCP, protoUDP} {
			cfg := defaultConfig()
			cfg.DataPlane, cfg.Protocol = plane, protocol
			require.ErrorIs(t, Validate(cfg), errReverseUDPDataPlane, "%s with %s", plane, protocol)
			cfg.UDPListen, cfg.UDPDst = ":5353", "127.0.0.1:53"
			if protocol == protoUDP {
				require.NoError(t, Validate(cfg), "%s with reverse UDP", plane)
			} else {
				require.ErrorIs(t, Validate(cfg), errReverseUDPDataPlane, "%s with %s and UDP flags", plane, protocol)
			}
		}
	}
}
