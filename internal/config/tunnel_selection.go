// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/fortunnels/client/internal/support"
)

// TunnelSelection describes the local target and the reserved address to serve.
type TunnelSelection struct {
	Protocol   string
	TargetAddr string
	URL        string
}

var (
	errTooManyPositionals = errors.New("too many positional arguments: at most 2 allowed (protocol and address)")
	errPositionalOrder    = errors.New("invalid argument order: protocol must come before address")
)

func registerTunnelFlags(fs *flag.FlagSet, s *TunnelSelection) {
	fs.StringVar(&s.TargetAddr, "local", s.TargetAddr, "Target address to tunnel")
	fs.StringVar(&s.Protocol, "protocol", s.Protocol, "Protocol (http, https, tcp, udp)")
	fs.StringVar(&s.URL, "url", "", "Reserved address to serve, e.g. myapp.<domain>, tcp://<host>:<port> or udp://<host>:<port>")
}

func validatePositionalArgs(args []string) error {
	if len(args) > 2 {
		return fmt.Errorf(
			"%w; supported protocols: %s, %s, %s, %s; use -protocol / -local for explicit values",
			errTooManyPositionals, protoHTTP, protoHTTPS, protoTCP, protoUDP,
		)
	}
	if len(args) != 2 {
		return nil
	}
	a0 := strings.ToLower(args[0])
	a1 := strings.ToLower(args[1])
	if isSupportedProtocol(a1) && !isSupportedProtocol(a0) {
		return fmt.Errorf(
			"%w (e.g. %s %s); or use -protocol and -local", errPositionalOrder, args[1], args[0],
		)
	}
	return nil
}

func (s *TunnelSelection) applyCreationPositionals(args []string, local, protocol bool) error {
	if len(args) == 0 {
		return nil
	}
	selectedProtocol := protoHTTP
	if len(args) == 2 {
		selectedProtocol = strings.ToLower(args[0])
		if err := validateProtocolFlag(selectedProtocol); err != nil {
			return err
		}
	} else if only := strings.ToLower(args[0]); isSupportedProtocol(only) {
		// A lone protocol word selects the protocol; the missing target is
		// reported later by the per-protocol "target address is required" check.
		setSelectionIfMissing(&s.Protocol, protocol, only)
		return nil
	}
	setSelectionIfMissing(&s.Protocol, protocol, selectedProtocol)
	if local {
		return nil
	}
	target := args[len(args)-1]
	if port := support.ParsePort(target); port != "" {
		target = targetForPort(s.Protocol, port)
	}
	if err := validateTargetAddress(target); err != nil {
		return err
	}
	s.TargetAddr = target
	return nil
}

func setSelectionIfMissing(selection *string, provided bool, value string) {
	if !provided {
		*selection = value
	}
}

func targetForPort(protocol, port string) string {
	if strings.EqualFold(strings.TrimSpace(protocol), protoUDP) {
		return "127.0.0.1:" + port
	}
	return "localhost:" + port
}

func isSupportedProtocol(p string) bool {
	switch p {
	case protoHTTP, protoHTTPS, protoTCP, protoUDP:
		return true
	default:
		return false
	}
}
