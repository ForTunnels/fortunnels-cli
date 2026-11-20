// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
)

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
	case ctrl.CodeQuotaExceeded:
		return "Your plan has no free reserved addresses. Release one or upgrade to a plan with more."
	case ctrl.CodeFeatureDisabled:
		return "Reserved and custom addresses are not available on your plan; they need a paid plan."
	case ctrl.CodeAddressInUse:
		return "Stop the other client that serves this address, then run the command again."
	default:
		return ""
	}
}

// reservationHint returns the hint for a reserved-address refusal, or an empty string for any other error.
func reservationHint(err error) string {
	var createErr *ctrl.TunnelCreateError
	if !errors.As(err, &createErr) {
		return ""
	}
	return hintForCode(createErr.Code)
}

// withReservationHint appends the hint for err when it is a reserved-address refusal.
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
		URL: strings.TrimSpace(cfg.URL), Client: httpClient, Bearer: bearer, CSRF: csrf,
	}
}
