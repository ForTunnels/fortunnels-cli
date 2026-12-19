// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package tunnelerr classifies network failures and formats tunnel creation
// errors for the CLI.
package tunnelerr

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/fortunnels/client/internal/serverorigin"
	"github.com/fortunnels/client/internal/terminal"
)

var (
	errServerUnreachable     = errors.New(terminal.Emoji("❌ ") + "Unable to connect to server")
	errUnknownTunnelCreation = errors.New("unknown error")
	errAccountRequired       = errors.New("tunnels require a signed-in account. A Free account is sufficient. " +
		"Sign in with -login and -pass-stdin, then run this command again. " +
		"Anonymous mode is available for HTTP/HTTPS only")
)

// HandleTunnelCreationError formats a user-friendly error for tunnel creation failures.
// Returns an error for the caller to handle (e.g. main exits); does not call os.Exit.
func HandleTunnelCreationError(err error, serverURL string, tunnelContext ...string) error {
	protocol, target := tunnelCreationContext(tunnelContext)
	if ServerGuidance(err) == "" && isAuthenticationRequired(err) && requiresSignedInAccount(protocol) {
		return accountRequiredTunnelError(protocol, target, serverURL)
	}
	if !serverAnswered(err) && (IsConnRefused(err) || IsDialTimeout(err)) {
		return fmt.Errorf("%w: %s\n   Make sure the server is running", errServerUnreachable, serverURL)
	}
	if err != nil {
		return fmt.Errorf("%sFailed to create tunnel: %w", terminal.Emoji("❌ "), err)
	}
	return fmt.Errorf("%sFailed to create tunnel: %w", terminal.Emoji("❌ "), errUnknownTunnelCreation)
}

// ServerGuidance reads a structured hint without parsing human-facing messages.
func ServerGuidance(err error) string {
	type guidedError interface{ ServerGuidance() string }
	var guided guidedError
	if errors.As(err, &guided) {
		return guided.ServerGuidance()
	}
	return ""
}

// serverAnswered reports whether err carries an HTTP status. The server was
// reached and replied, so its message must not be read as a connection failure
// just because it mentions a timeout or a refused connection.
func serverAnswered(err error) bool {
	type httpStatusError interface{ HTTPStatus() int }
	var answered httpStatusError
	return errors.As(err, &answered) && answered.HTTPStatus() > 0
}

func isAuthenticationRequired(err error) bool {
	if err == nil {
		return false
	}
	type codedError interface{ ErrorCode() string }
	var coded codedError
	if errors.As(err, &coded) && coded.ErrorCode() == "authentication_required" {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "authentication_required")
}

func accountRequiredTunnelError(protocol, target, serverURL string) error {
	canonical := strings.ToLower(strings.TrimSpace(protocol))
	label := strings.ToUpper(canonical)
	port := tunnelTargetPort(target)
	loginURL := configuredLoginURL(serverURL)
	var originFlag string
	if origin, err := serverorigin.Parse(serverURL); err == nil {
		originFlag = ` --server="` + origin + `"`
	}
	return fmt.Errorf(
		"%s %w.\n"+
			"   Example: fortunnels %s %s -login YOUR_LOGIN -pass-stdin%s\n"+
			"   Sign in or register: %s",
		label, errAccountRequired, canonical, port, originFlag, loginURL,
	)
}

func tunnelCreationContext(values []string) (protocol, target string) {
	if len(values) > 0 {
		protocol = values[0]
	}
	if len(values) > 1 {
		target = values[1]
	}
	return protocol, target
}

func requiresSignedInAccount(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "tcp", "udp":
		return true
	default:
		return false
	}
}

func tunnelTargetPort(target string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil && port != "" {
		return port
	}
	if target = strings.TrimSpace(target); target != "" && !strings.Contains(target, ":") {
		return target
	}
	return "PORT"
}

func configuredLoginURL(serverURL string) string {
	safe := terminal.SanitizeText(serverURL)
	u, err := url.Parse(safe)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return safe
	}
	u.Path = "/login"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
