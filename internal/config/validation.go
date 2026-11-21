// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/fortunnels/client/internal/support"
)

// MaxPingInterval bounds the WebSocket ping interval before its read deadline expires.
const MaxPingInterval = 45 * time.Second

// Validate ensures CLI configuration is consistent.
func Validate(cfg *Config) error {
	if err := validateProtocolFlag(cfg.Protocol); err != nil {
		return err
	}
	if err := validateReservedURL(cfg); err != nil {
		return err
	}
	if err := validateDataPlaneTransport(cfg); err != nil {
		return err
	}
	if err := ValidateServerURL(cfg.ServerURL); err != nil {
		return err
	}
	if err := validateTargetAddressIfNeeded(cfg); err != nil {
		return err
	}
	if err := enforceEncryptionRequirements(cfg); err != nil {
		return err
	}
	if err := validateLoginPasswordPair(cfg); err != nil {
		return err
	}
	if err := ValidateUDPModeFlags(cfg); err != nil {
		return err
	}
	if err := ValidateUDPExposeLocalOptions(cfg); err != nil {
		return err
	}
	if err := validateEncryptDataPlane(cfg); err != nil {
		return err
	}
	if err := validateKeepaliveIntervals(cfg); err != nil {
		return err
	}
	warnOnSensitiveFlagUsage(cfg)
	return nil
}

var errEncryptDataPlane = errors.New("--encrypt is not supported on this data-plane transport")

// Data-plane transports selectable with -dp.
const (
	planeWS   = "ws"
	planeQUIC = "quic"
	planeDTLS = "dtls"
)

var (
	errUnknownDataPlane    = errors.New("unsupported data-plane transport")
	errReverseUDPDataPlane = errors.New("data-plane transport requires reverse UDP mode")
)

// validateDataPlaneTransport rejects an unknown -dp value. Falling back to WS
// would silently run a transport the user did not ask for.
func validateDataPlaneTransport(cfg *Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.DataPlane)) {
	case "", planeWS:
		return nil
	case planeQUIC, planeDTLS:
		if strings.EqualFold(cfg.Protocol, protoUDP) && IsUDPReverseMode(cfg) {
			return nil
		}
		return fmt.Errorf("%w: %q; use -dp ws or configure UDP with --udp-listen and --udp-dst", errReverseUDPDataPlane, cfg.DataPlane)
	default:
		return fmt.Errorf("%w: %q\n   Supported: %s, %s, %s", errUnknownDataPlane, cfg.DataPlane, planeWS, planeQUIC, planeDTLS)
	}
}

// validateEncryptDataPlane rejects --encrypt where no PSK layer exists: the
// QUIC and DTLS reverse UDP planes carry datagrams outside smux streams, so
// accepting the flag would leave users believing traffic has an extra layer.
func validateEncryptDataPlane(cfg *Config) error {
	if !cfg.Encrypt || !IsUDPReverseMode(cfg) {
		return nil
	}
	switch plane := strings.ToLower(strings.TrimSpace(cfg.DataPlane)); plane {
	case planeQUIC, planeDTLS:
		return fmt.Errorf("%w (-dp %s is already encrypted); use -dp ws or drop --encrypt", errEncryptDataPlane, plane)
	default:
		return nil
	}
}

func validateKeepaliveIntervals(cfg *Config) error {
	if cfg.PingInterval <= 0 || cfg.PingInterval > MaxPingInterval {
		return fmt.Errorf("ping interval must be greater than 0 and no more than %s", MaxPingInterval)
	}
	if cfg.PingTimeout <= 0 {
		return fmt.Errorf("ping timeout must be greater than 0")
	}
	if cfg.SmuxInterval <= 0 || cfg.SmuxTimeout <= cfg.SmuxInterval {
		return fmt.Errorf("smux keepalive timeout must be greater than interval, and interval must be greater than 0")
	}
	return nil
}

// validateLoginPasswordPair returns an error if --login is provided without a password.
// Password may come from --pass, --pass-file, --pass-stdin, or FORTUNNELS_PASSWORD.
func validateLoginPasswordPair(cfg *Config) error {
	if cfg.TokenFlagProvided && strings.TrimSpace(cfg.Token) != "" {
		return nil
	}
	if strings.TrimSpace(cfg.Login) == "" {
		return nil
	}
	if strings.TrimSpace(cfg.Password) != "" {
		return nil
	}
	return fmt.Errorf("when using --login, provide password via --pass, --pass-file, --pass-stdin, or FORTUNNELS_PASSWORD")
}

func validateProtocolFlag(protocol string) error {
	switch strings.ToLower(protocol) {
	case protoHTTP, protoHTTPS, protoTCP, protoUDP:
		return nil
	default:
		return fmt.Errorf("unsupported protocol: %s\n   Supported: http, https, tcp, udp", protocol)
	}
}

// ValidateServerURL accepts an https URL, or an http URL whose host is local.
// Anything else would send credentials in cleartext.
func ValidateServerURL(serverURL string) error {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid configured server URL")
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLocalServerHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("insecure HTTP configured server URL is only allowed for local development")
	default:
		return fmt.Errorf("unsupported configured server URL scheme %q; use https://", u.Scheme)
	}
}

func isLocalServerHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		if strings.HasSuffix(host, ".localhost") {
			return true
		}
		// An IPv6 literal has no dots either; among IP addresses only the two
		// loopback literals above are local.
		if _, err := netip.ParseAddr(host); err == nil {
			return false
		}
		// Docker Compose and other local test stacks use single-label service names.
		return !strings.Contains(host, ".")
	}
}

func validateTargetAddressIfNeeded(cfg *Config) error {
	protocol := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	switch protocol {
	case protoHTTP, protoHTTPS, protoTCP:
		return validateTargetAddress(cfg.TargetAddr)
	case protoUDP:
		if IsUDPExposeLocalMode(cfg) {
			return validateTargetAddress(cfg.TargetAddr)
		}
		return nil
	default:
		return nil
	}
}

var (
	errInvalidTargetAddress = errors.New("invalid target address\n   Expected format host:port, e.g. 127.0.0.1:8000\n   Make sure the address is correct and reachable")
	errInvalidTargetPort    = errors.New("invalid port\n   Valid range: 1-65535")
)

// IsTargetValidationError reports whether parsing or validation rejected a local target.
func IsTargetValidationError(err error) bool {
	return errors.Is(err, errInvalidTargetAddress) || errors.Is(err, errInvalidTargetPort)
}

func validateTargetAddress(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || !validTargetHost(host, strings.HasPrefix(addr, "[")) {
		return errInvalidTargetAddress
	}
	if pnum, e := strconv.Atoi(portStr); e != nil || support.ParsePort(portStr) != portStr || pnum <= 0 || pnum > 65535 {
		return errInvalidTargetPort
	}
	return nil
}

func validTargetHost(host string, bracketed bool) bool {
	if bracketed {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6()
	}
	return host != "" && !strings.ContainsAny(host, "/\\[]?#@%") && !strings.ContainsFunc(host, unicode.IsSpace)
}

func enforceEncryptionRequirements(cfg *Config) error {
	if cfg.EncryptRequireV2 && !cfg.Encrypt {
		return errEncryptRequireV2
	}
	if !cfg.Encrypt {
		return nil
	}
	psk := strings.TrimSpace(cfg.PSK)
	if psk == "" {
		return fmt.Errorf("empty PSK\n   Provide a non-empty --psk when using --encrypt")
	}
	if len(psk) < 32 {
		return fmt.Errorf("PSK is too short\n   Use at least 32 characters for --psk")
	}
	return nil
}

var errEncryptRequireV2 = errors.New("--encrypt-require-v2 requires --encrypt")

func warnOnSensitiveFlagUsage(cfg *Config) {
	type secretFlag struct {
		label string
		used  bool
		value string
	}
	entries := []secretFlag{
		{label: "--token", used: cfg.TokenFlagProvided, value: cfg.Token},
		{label: "--pass", used: cfg.PasswordFlagProvided, value: cfg.Password},
		{label: "--psk", used: cfg.PSKFlagProvided, value: cfg.PSK},
		{label: "--dp-auth-token", used: cfg.DPAuthTokenFlagProvided, value: cfg.DPAuthToken},
		{label: "--dp-auth-secret", used: cfg.DPAuthSecretFlagProvided, value: cfg.DPAuthSecret},
	}
	for _, entry := range entries {
		if entry.used && strings.TrimSpace(entry.value) != "" {
			fmt.Fprintf(os.Stderr, "⚠️  %s was provided via CLI and is visible to other local users in process listings "+
				"and shell history while the client runs; use %s-file or %s-stdin instead\n", entry.label, entry.label, entry.label)
		}
	}
}
