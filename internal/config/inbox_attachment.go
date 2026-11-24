// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"flag"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fortunnels/client/internal/support"
)

var (
	errInboxIDRequired       = errors.New("--tunnel-id requires a tunnel ID")
	errInboxIDInvalid        = errors.New("invalid --tunnel-id")
	errInboxAlternative      = errors.New("--tunnel-id cannot be combined with --url, --user, or reverse UDP")
	errInboxTransport        = errors.New("--tunnel-id requires the WebSocket data plane")
	errInboxCredential       = errors.New("--tunnel-id uses server-issued data-plane credentials")
	errInboxAccount          = errors.New("--tunnel-id requires owner authentication")
	errInboxProtocol         = errors.New("webhook inbox attachment requires HTTP or HTTPS")
	errInboxTargetSyntax     = errors.New("expected an HTTP(S) protocol or target address")
	errInboxProtocolMismatch = errors.New("requested protocol differs from the saved inbox")
	errInboxTargetMismatch   = errors.New("requested local target differs from the saved inbox")
	errInboxConfirmTarget    = errors.New("confirm the saved non-loopback inbox target with --local")
	inboxIDPattern           = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
)

func (c *Config) selectTunnel(fs *flag.FlagSet, args []string, local, protocol bool) error {
	if !flagWasSet(fs, "tunnel-id") {
		return c.applyCreationPositionals(args, local, protocol)
	}
	switch {
	case c.TunnelID == "":
		return errInboxIDRequired
	case !inboxIDPattern.MatchString(c.TunnelID):
		return errInboxIDInvalid
	case flagWasSet(fs, "url", "user", "udp-listen", "udp-dst"):
		return errInboxAlternative
	case flagWasSet(fs, "dp-auth-token", "dp-auth-secret", "dp-auth-token-file", "dp-auth-secret-file"):
		return errInboxCredential
	case c.DPAuthTokenFromStdin || c.DPAuthSecretFromStdin:
		return errInboxCredential
	}
	return c.selectInboxPositionals(args, local, protocol)
}

func flagWasSet(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || slices.Contains(names, f.Name) })
	return found
}

func (s *TunnelSelection) selectInboxPositionals(args []string, local, protocol bool) error {
	s.protocolProvided, s.targetProvided = protocol, local
	if !protocol {
		s.Protocol = ""
	}
	if !local {
		s.TargetAddr = ""
	}
	if len(args) == 0 {
		return nil
	}
	if first := strings.ToLower(args[0]); isSupportedProtocol(first) {
		if protocol && !strings.EqualFold(strings.TrimSpace(s.Protocol), first) {
			return errInboxProtocolMismatch
		}
		s.Protocol, s.protocolProvided = first, true
		args = args[1:]
	}
	return s.selectInboxTarget(args)
}

func (s *TunnelSelection) selectInboxTarget(args []string) error {
	if len(args) == 0 {
		return nil
	}
	if len(args) != 1 {
		return errInboxTargetSyntax
	}
	target := args[0]
	if port := support.ParsePort(target); port != "" {
		target = targetForPort(protoHTTP, port)
	}
	if err := validateTargetAddress(target); err != nil {
		return err
	}
	if s.targetProvided && normalizeInboxTarget(s.TargetAddr) != normalizeInboxTarget(target) {
		return errInboxTargetMismatch
	}
	s.TargetAddr, s.targetProvided = target, true
	return nil
}

func validateSelectedTunnel(c *Config) error {
	if c.TunnelID == "" {
		return validateProtocolFlag(c.Protocol)
	}
	switch {
	case !inboxIDPattern.MatchString(c.TunnelID):
		return errInboxIDInvalid
	case hasInboxAlternative(c):
		return errInboxAlternative
	case c.DataPlane != "" && c.DataPlane != planeWS:
		return errInboxTransport
	case hasInboxCallerCredential(c):
		return errInboxCredential
	case !hasInboxAccount(c):
		return errInboxAccount
	case hasUnsupportedInboxProtocol(c):
		return errInboxProtocol
	default:
		return nil
	}
}

func hasInboxAlternative(c *Config) bool {
	return c.URL != "" || c.UDPListen != "" || c.UDPDst != ""
}

func hasInboxCallerCredential(c *Config) bool {
	return c.DPAuthToken != "" || c.DPAuthSecret != "" || c.DPAuthTokenFlagProvided || c.DPAuthSecretFlagProvided ||
		c.DPAuthTokenFile != "" || c.DPAuthSecretFile != "" || c.DPAuthTokenFromStdin || c.DPAuthSecretFromStdin
}

func hasUnsupportedInboxProtocol(c *Config) bool {
	return (c.protocolProvided || c.Protocol != "") && !isInboxProtocol(c.Protocol)
}

func hasInboxAccount(c *Config) bool {
	return strings.TrimSpace(c.Token) != "" || (strings.TrimSpace(c.Login) != "" && strings.TrimSpace(c.Password) != "")
}

func validateSelectedTarget(c *Config) error {
	if c.TunnelID == "" {
		return validateTargetAddressIfNeeded(c)
	}
	if c.targetProvided || c.TargetAddr != "" {
		return validateTargetAddress(c.TargetAddr)
	}
	return nil
}

func isInboxProtocol(protocol string) bool {
	return protocol == protoHTTP || protocol == protoHTTPS
}

// ValidateSavedInboxTarget validates the destination returned by the attachment API.
func ValidateSavedInboxTarget(protocol, target string) error {
	if !isInboxProtocol(strings.ToLower(strings.TrimSpace(protocol))) {
		return errInboxProtocol
	}
	return validateTargetAddress(target)
}

// ResolveInboxTarget checks the saved destination against the user's selection
// and returns the protocol and target the client will keep for this run.
func (s *TunnelSelection) ResolveInboxTarget(savedProtocol, savedTarget string) (protocol, target string, err error) {
	protocol = strings.ToLower(strings.TrimSpace(savedProtocol))
	if err := ValidateSavedInboxTarget(protocol, savedTarget); err != nil {
		return "", "", err
	}
	target = normalizeInboxTarget(savedTarget)
	switch {
	case (s.protocolProvided || s.Protocol != "") && s.Protocol != protocol:
		return "", "", errInboxProtocolMismatch
	case s.targetProvided || s.TargetAddr != "":
		if normalizeInboxTarget(s.TargetAddr) != target {
			return "", "", errInboxTargetMismatch
		}
	case !isInboxLoopback(target):
		return "", "", errInboxConfirmTarget
	}
	return protocol, target, nil
}

func normalizeInboxTarget(target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return ""
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(number))
}

func isInboxLoopback(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && ip.IsLoopback())
}
