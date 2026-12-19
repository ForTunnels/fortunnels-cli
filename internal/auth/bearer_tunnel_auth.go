// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/fortunnels/client/internal/tunnelerr"
)

var errCredentialRejected = errors.New("not accepted by the server")

// CredentialSource identifies a bearer credential and where it came from, so
// rejection guidance can point at the right place to update it.
type CredentialSource struct {
	Bearer         string
	FromConfigFile bool
	ConfigPath     string
}

// MapCreateTunnelAuthError returns a friendly error when tunnel create failed because
// the server rejected a non-empty bearer credential (401).
func MapCreateTunnelAuthError(createErr error, source CredentialSource, protocol string) error {
	if createErr == nil || strings.TrimSpace(source.Bearer) == "" {
		return nil
	}
	if !isUnauthorizedTunnelCreateError(createErr) {
		return nil
	}
	if guidance := tunnelerr.ServerGuidance(createErr); guidance != "" {
		if source.FromConfigFile {
			return fmt.Errorf("saved credentials in %s were %w: %s", credentialConfigPath(source), errCredentialRejected, guidance)
		}
		return fmt.Errorf("bearer token from --token or FORTUNNELS_TOKEN was %w: %s", errCredentialRejected, guidance)
	}
	return errBearerRejectedAsGuest(source, protocol)
}

func isUnauthorizedTunnelCreateError(err error) bool {
	type codedHTTPError interface {
		HTTPStatus() int
		ErrorCode() string
	}
	var coded codedHTTPError
	if errors.As(err, &coded) {
		return coded.HTTPStatus() == http.StatusUnauthorized || coded.ErrorCode() == "authentication_required"
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "status 401") || strings.Contains(msg, "status code 401")
}

// TunnelGuestSignals carries create-response fields used to detect guest fallback.
type TunnelGuestSignals struct {
	IsGuest bool
	UserID  int64
}

// TunnelLooksLikeGuest reports whether a tunnel create response indicates guest ownership.
// POST /api/tunnels may omit is_guest even for guest tunnels; user_id 0 is the reliable signal.
func TunnelLooksLikeGuest(s TunnelGuestSignals) bool {
	if s.IsGuest {
		return true
	}
	return s.UserID == 0
}

// CheckBearerNotRejectedAsGuest returns an error when the server created a guest tunnel
// despite a non-empty bearer token (revoked, invalid, or expired on server).
func CheckBearerNotRejectedAsGuest(source CredentialSource, tun TunnelGuestSignals, protocol string) error {
	if strings.TrimSpace(source.Bearer) == "" || !TunnelLooksLikeGuest(tun) {
		return nil
	}
	return errBearerRejectedAsGuest(source, protocol)
}

func errBearerRejectedAsGuest(source CredentialSource, protocol string) error {
	if requiresAccount(protocol) {
		if source.FromConfigFile {
			return fmt.Errorf(
				"saved credentials in %s were not accepted by the server (revoked, invalid, or expired); sign in with -login and -pass-stdin, then run this command again",
				credentialConfigPath(source),
			)
		}
		return fmt.Errorf("credentials were not accepted by the server (revoked, invalid, or expired); sign in with -login and -pass-stdin, then run this command again")
	}
	if source.FromConfigFile {
		configPath := credentialConfigPath(source)
		return fmt.Errorf(
			"saved authtoken in %s was not accepted by the server (revoked, invalid, or expired); "+
				"update with `fortunnels config add-authtoken <new-token>` (create a token in dashboard Settings first), "+
				"or remove agent.authtoken from %s to run without credentials (guest mode), "+
				"or use --login with password or --token with a valid token",
			configPath, configPath,
		)
	}
	return fmt.Errorf(
		"bearer token was not accepted by the server (revoked, invalid, or expired); " +
			"use `fortunnels config add-authtoken <new-token>` to save a new token (create a token in dashboard Settings first), " +
			"or clear explicit --token / FORTUNNELS_TOKEN to run without credentials (guest mode), " +
			"or use --login with password or --token with a valid token",
	)
}

func requiresAccount(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "tcp", "udp":
		return true
	default:
		return false
	}
}

func credentialConfigPath(source CredentialSource) string {
	if path := strings.TrimSpace(source.ConfigPath); path != "" {
		return path
	}
	return "fortunnels.yml"
}
