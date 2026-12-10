// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package serverorigin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

var (
	errRedirectOrigin = errors.New("refused HTTP redirect outside the configured server origin")
	errRedirectLimit  = errors.New("stopped after 10 redirects")
	errRedirectURL    = errors.New("refused HTTP redirect with an invalid destination")
)

// CheckRedirect confines requests to their initial origin and preserves the
// default HTTP client's redirect limit.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || req.URL.User != nil || !sameOrigin(via[0].URL, req.URL) {
		return errRedirectOrigin
	}
	if len(via) >= 10 {
		return errRedirectLimit
	}
	return nil
}

// RedactRedirectError removes the rejected destination from redirect diagnostics.
func RedactRedirectError(err error, redirectsRestricted bool) error {
	if errors.Is(err, errRedirectOrigin) {
		return errRedirectOrigin
	}
	if errors.Is(err, errRedirectLimit) {
		return errRedirectLimit
	}
	// net/http reports malformed Location before calling CheckRedirect and
	// provides no typed cause for that failure. Do not retain the raw header.
	var requestErr *url.Error
	if redirectsRestricted && errors.As(err, &requestErr) &&
		strings.HasPrefix(requestErr.Err.Error(), "failed to parse Location header ") {
		return errRedirectURL
	}
	return err
}

// IsRedirectError reports whether the configured redirect policy stopped a request.
func IsRedirectError(err error) bool {
	return errors.Is(err, errRedirectOrigin) || errors.Is(err, errRedirectLimit) || errors.Is(err, errRedirectURL)
}
