// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fortunnels/client/internal/support"
)

// TunnelSelection describes the local target and the reserved address or inbox to serve.
type TunnelSelection struct {
	Protocol   string
	TargetAddr string
	URL        string
	TunnelID   string
	// An explicit empty value must not be replaced with the saved value.
	protocolProvided bool
	targetProvided   bool
	// AllowPorts is the raw --allow-ports list; AllowedPorts holds its parsed
	// ports, the only ports besides the target port that server-opened streams
	// may reach on the target host.
	AllowPorts   string
	AllowedPorts []int
}

var (
	errTooManyPositionals = errors.New("too many positional arguments: at most 2 allowed (protocol and address)")
	errPositionalOrder    = errors.New("invalid argument order: protocol must come before address")
)

func registerTunnelFlags(fs *flag.FlagSet, s *TunnelSelection) {
	fs.StringVar(&s.TargetAddr, "local", s.TargetAddr, "Target address to tunnel")
	fs.StringVar(&s.Protocol, "protocol", s.Protocol, "Protocol (http, https, tcp, udp)")
	fs.StringVar(&s.URL, "url", "", "Reserved address to serve, e.g. myapp.<domain>, tcp://<host>:<port> or udp://<host>:<port>")
	fs.StringVar(&s.TunnelID, "tunnel-id", "", "Attach to a webhook inbox owned by your account")
	fs.StringVar(&s.AllowPorts, "allow-ports", "",
		"Comma-separated extra ports on the target host the server may connect to, e.g. 3001,3002 for webhook gateway local-port destinations")
}

var errAllowPorts = errors.New("invalid --allow-ports")

// ParseAllowedPorts parses a comma-separated --allow-ports list. Every entry
// must be a decimal port in 1-65535; duplicates are dropped.
func ParseAllowedPorts(list string) ([]int, error) {
	list = strings.TrimSpace(list)
	if list == "" {
		return nil, nil
	}
	var ports []int
	for _, field := range strings.Split(list, ",") {
		field = strings.TrimSpace(field)
		port, err := strconv.Atoi(field)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != field {
			return nil, fmt.Errorf("%w: %q is not a port in 1-65535", errAllowPorts, field)
		}
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	return ports, nil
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
