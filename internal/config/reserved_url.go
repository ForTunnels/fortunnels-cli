// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

var (
	errReservedURLReverse   = errors.New("--url does not support reverse UDP mode (--udp-listen, --udp-dst)")
	errReservedURLSyntax    = errors.New("invalid --url: expected label.<domain>, an http(s) URL, tcp://host:port or udp://host:port")
	errReservedURLMismatch  = errors.New("--url does not match the tunnel protocol")
	errReservedURLPortParts = errors.New("invalid --url: tcp:// and udp:// addresses need a host and a port from 1 to 65535")
)

// validateReservedURL checks --url against the selected protocol so a mismatch fails before any
// request is sent. HTTP accepts a bare host or an http(s) URL; TCP and UDP need their own scheme.
func validateReservedURL(cfg *Config) error {
	raw := strings.TrimSpace(cfg.URL)
	if raw == "" {
		return nil
	}
	if hasReverseUDPFlags(cfg) {
		return errReservedURLReverse
	}
	scheme, rest := splitReservedURLScheme(raw)
	switch scheme {
	case "", protoHTTP, protoHTTPS:
		return checkHTTPReservedURL(cfg.Protocol, rest)
	case protoTCP, protoUDP:
		return checkPortReservedURL(cfg.Protocol, scheme, raw)
	default:
		return fmt.Errorf("%w (unsupported scheme %q)", errReservedURLSyntax, scheme)
	}
}

func hasReverseUDPFlags(cfg *Config) bool {
	return strings.TrimSpace(cfg.UDPListen) != "" || strings.TrimSpace(cfg.UDPDst) != ""
}

// splitReservedURLScheme separates a lower-case scheme from the rest; a bare host has an empty scheme.
func splitReservedURLScheme(raw string) (scheme, rest string) {
	before, after, found := strings.Cut(raw, "://")
	if !found {
		return "", raw
	}
	return strings.ToLower(before), after
}

func checkHTTPReservedURL(protocol, rest string) error {
	if protocol != protoHTTP && protocol != protoHTTPS {
		return fmt.Errorf("%w: %s needs a tcp:// or udp:// address", errReservedURLMismatch, protocol)
	}
	host, _, _ := strings.Cut(rest, "/")
	if host == "" || strings.ContainsAny(host, " \t@?#") {
		return errReservedURLSyntax
	}
	return nil
}

func checkPortReservedURL(protocol, scheme, raw string) error {
	if protocol != scheme {
		return fmt.Errorf("%w: a %s:// address needs the %s protocol, not %s", errReservedURLMismatch, scheme, scheme, protocol)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || (parsed.Path != "" && parsed.Path != "/") {
		return errReservedURLPortParts
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return errReservedURLPortParts
	}
	return nil
}
