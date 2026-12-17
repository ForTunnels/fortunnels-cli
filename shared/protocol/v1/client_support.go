// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package v1

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
)

// ClientDownloadURL is the only destination the client offers for upgrades.
const ClientDownloadURL = "https://fortunnels.ru/#downloads"

// ClientNotice carries optional advice. Consumers decode it separately from
// required fields so unknown or malformed advice cannot break a tunnel.
type ClientNotice struct {
	Installed          int64  `json:"installed"`
	Latest             int64  `json:"latest"`
	State              string `json:"state"`
	EarliestRetirement string `json:"earliest_retirement"`
	DownloadURL        string `json:"download_url"`
}

// TrustClientSupport limits decisions to secure connections and local servers.
func TrustClientSupport(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return false
	}
	switch u.Scheme {
	case "https", "wss":
		return true
	case "http", "ws":
		return u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
	}
	return false
}

// A refusal is distinct from an optional notice and never includes remote text.
type clientRefusalError string

func (e clientRefusalError) Error() string {
	return string(e) + " Download a supported client at " + ClientDownloadURL
}

// ClientRefusal recognizes only explicit terminal codes on a trusted channel.
func ClientRefusal(code string) error {
	switch code {
	case "client_retired":
		return clientRefusalError("This client build is retired and no longer supported.")
	case "client_revoked":
		return clientRefusalError("This client build was revoked.")
	}
	return nil
}

// IsClientRefusal reports whether an error must end all reconnect attempts.
func IsClientRefusal(err error) bool {
	var refusal clientRefusalError
	return errors.As(err, &refusal)
}

// DecodeClientRefusal reads the code independently of optional fields. Callers
// check the response status and origin before interpreting a rejection.
func DecodeClientRefusal(body []byte) error {
	var wire struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &wire) == nil {
		return ClientRefusal(wire.Code)
	}
	return nil
}

// ReadClientRefusal bounds failed upgrade and status response bodies.
func ReadClientRefusal(body io.Reader) error {
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err == nil && len(data) <= limit {
		return DecodeClientRefusal(data)
	}
	return nil
}
