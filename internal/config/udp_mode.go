// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/fortunnels/client/internal/support"
)

var errUDPPortRange = errors.New("port must be between 0 and 65535")

// IsUDPReverseMode reports whether advanced reverse UDP proxy flags are both set.
func IsUDPReverseMode(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	return strings.TrimSpace(cfg.UDPListen) != "" && strings.TrimSpace(cfg.UDPDst) != ""
}

// IsUDPExposeLocalMode reports ngrok-style UDP when protocol is udp and reverse flags are absent.
func IsUDPExposeLocalMode(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(cfg.Protocol), protoUDP) && !IsUDPReverseMode(cfg)
}

// ValidateUDPModeFlags checks the reverse-mode flag pair and address syntax.
func ValidateUDPModeFlags(cfg *Config) error {
	if cfg == nil || !strings.EqualFold(strings.TrimSpace(cfg.Protocol), protoUDP) {
		return nil
	}
	hasListen := strings.TrimSpace(cfg.UDPListen) != ""
	hasDst := strings.TrimSpace(cfg.UDPDst) != ""
	if hasListen != hasDst {
		return fmt.Errorf("UDP reverse mode requires both --udp-listen and --udp-dst; omit both for expose-local mode (e.g. fortunnels udp 9000)")
	}
	if !hasListen {
		return nil
	}
	if err := validateUDPAddress(cfg.UDPListen); err != nil {
		return fmt.Errorf("invalid UDP listen address: %w", err)
	}
	if err := validateUDPAddress(cfg.UDPDst); err != nil {
		return fmt.Errorf("invalid UDP destination: %w", err)
	}
	return nil
}

func validateUDPAddress(address string) error {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	digits := port
	if strings.HasPrefix(port, "+") || strings.HasPrefix(port, "-") {
		digits = port[1:]
	}
	if support.ParsePort(digits) == "" {
		return nil
	}
	number, err := strconv.ParseInt(port, 10, 32)
	if err != nil || number < 0 || number > 65535 {
		return errUDPPortRange
	}
	return nil
}

// ValidateUDPExposeLocalOptions rejects unsupported expose-local combinations.
func ValidateUDPExposeLocalOptions(cfg *Config) error {
	if !IsUDPExposeLocalMode(cfg) {
		return nil
	}
	if plane := strings.ToLower(strings.TrimSpace(cfg.DataPlane)); plane != "" && plane != "ws" {
		return fmt.Errorf("UDP expose-local mode requires WS data-plane; use --udp-listen and --udp-dst for advanced reverse mode with quic/dtls")
	}
	if cfg.Encrypt {
		return fmt.Errorf("UDP expose-local mode does not support --encrypt yet; use advanced reverse mode or disable encryption")
	}
	return nil
}
