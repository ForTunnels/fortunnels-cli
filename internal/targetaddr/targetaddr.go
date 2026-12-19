// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package targetaddr validates local tunnel target addresses.
package targetaddr

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

var (
	// ErrInvalidAddress reports a target that is not a valid host:port pair.
	ErrInvalidAddress = errors.New("invalid target address\n   Expected format host:port, e.g. 127.0.0.1:8000\n   Make sure the address is correct and reachable")
	// ErrInvalidPort reports a port outside the canonical decimal 1-65535 range.
	ErrInvalidPort = errors.New("invalid port\n   Valid range: 1-65535")
)

// Validate checks that addr is a canonical host:port target with a decimal
// port in 1-65535.
func Validate(addr string) error {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil || !validHost(host, strings.HasPrefix(addr, "[")) {
		return ErrInvalidAddress
	}
	if port, parseErr := strconv.Atoi(portText); parseErr != nil || !isDigits(portText) ||
		port <= 0 || port > 65535 {
		return ErrInvalidPort
	}
	return nil
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func validHost(host string, bracketed bool) bool {
	if bracketed {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is6()
	}
	return host != "" && !strings.ContainsAny(host, "/\\[]?#@%") && !strings.ContainsFunc(host, unicode.IsSpace)
}
