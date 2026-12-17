// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
)

var errReservationChanged = errors.New("replacement tunnel does not match the reserved address or account")

// serveWithReservationRecovery keeps the original credentials and --url across
// replacements. Only the authenticated status poll can request a new tunnel.
// The server still enforces plan limits and refuses a live incumbent.
func serveWithReservationRecovery(ctx context.Context, cfg *config.Config, request *ctrl.CreateRequest, current *ctrl.CreatedTunnel) error {
	for {
		err := serveCreatedTunnel(ctx, cfg, request, current)
		if !errors.Is(err, ctrl.ErrReservationInactive) {
			return err
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		next, err := createForServing(ctx, cfg, request)
		if err != nil && errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		if err != nil {
			return err
		}
		if next.IsGuest || next.UserID != current.UserID || next.PublicURL != current.PublicURL {
			return errReservationChanged
		}
		current = next
	}
}

// hintForCode returns the one-line next step for a reserved-address refusal code, or an empty string.
func hintForCode(code string) string {
	switch code {
	case ctrl.CodeReservationFrozen:
		return "Your plan no longer covers this reservation. Change the plan or release other reserved addresses."
	case ctrl.CodeReservationNotFound:
		return "Reserve this address first on the Tunnels page of the dashboard."
	case ctrl.CodeAddressUnavailable:
		return "This address is not available to your account. Check it or reserve another one on the Tunnels page."
	case ctrl.CodeInvalidURL:
		return "Use label.<domain> or an http(s) URL for HTTP, tcp://host:port for TCP and udp://host:port for UDP, on this server's domain."
	case ctrl.CodeFeatureDisabled:
		return "Reserved and custom addresses are not available on your plan; they need a paid plan."
	case ctrl.CodeAddressInUse:
		return "Stop the other client that serves this address, then run the command again."
	default:
		return ""
	}
}

// reservationHint returns the hint for an address or quota refusal, or an empty string for other errors.
func reservationHint(err error) string {
	var createErr *ctrl.TunnelCreateError
	if !errors.As(err, &createErr) || createErr.Guidance != "" {
		return ""
	}
	if createErr.Code == ctrl.CodeQuotaExceeded {
		switch createErr.Quota {
		case "max_concurrent_tunnels":
			return "Your plan's concurrent tunnel limit is reached. Stop an active tunnel or upgrade your plan."
		case "max_reserved_addresses":
			return "Your plan has no free reserved addresses. Release one or upgrade to a plan with more."
		}
		return "Your plan's quota is reached. Check your plan limits or upgrade your plan."
	}
	return hintForCode(createErr.Code)
}

// withReservationHint appends the applicable address or quota hint to err.
func withReservationHint(err error) error {
	hint := reservationHint(err)
	if err == nil || hint == "" {
		return err
	}
	return fmt.Errorf("%w\n   Hint: %s", err, hint)
}

// newCreateRequest builds the creation request for cfg. With --url it asks for the reserved address,
// and the caller waits for a live session on it to end; without it the request is an ordinary tunnel.
func newCreateRequest(cfg *config.Config, httpClient *http.Client, bearer, csrf string) *ctrl.CreateRequest {
	return &ctrl.CreateRequest{
		ServerURL: cfg.ServerURL, LocalAddr: cfg.TargetAddr, Protocol: cfg.Protocol, UserID: cfg.UserID,
		URL: strings.TrimSpace(cfg.URL), Client: httpClient, Bearer: bearer, CSRF: csrf, ClientVersion: version, Notices: ctrl.NewClientNotices(cfg.ServerURL, version),
	}
}
