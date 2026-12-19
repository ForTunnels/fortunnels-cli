// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package serverorigin

import (
	"errors"
	"fmt"
	"net/url"
)

var (
	errInvalidServerURL  = errors.New("invalid configured server URL")
	errServerURLScheme   = errors.New("use http:// or https://")
	errInsecureServerURL = errors.New("insecure HTTP configured server URL is only allowed for local development")
)

// ValidateHTTPURL requires an absolute HTTP or HTTPS URL with a host.
func ValidateHTTPURL(serverURL string) error {
	_, err := parseHTTPURL(serverURL)
	return err
}

// ValidateHTTPSOrLocalHTTPURL validates legacy endpoints that require TLS for
// remote hosts while allowing local development HTTP.
func ValidateHTTPSOrLocalHTTPURL(serverURL string) error {
	u, err := parseHTTPURL(serverURL)
	if err != nil {
		return err
	}
	if u.Scheme == schemeHTTP && !IsLocalHost(u.Hostname()) {
		return errInsecureServerURL
	}
	return nil
}

func parseHTTPURL(serverURL string) (*url.URL, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errInvalidServerURL
	}

	switch u.Scheme {
	case schemeHTTPS, schemeHTTP:
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported configured server URL scheme %q; %w", u.Scheme, errServerURLScheme)
	}
}
