// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package serverorigin validates explicit runtime server destinations.
package serverorigin

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

var errInvalidOrigin = errors.New("invalid configured server URL: use an absolute HTTP or HTTPS origin without credentials, path, query or fragment")

// Parse validates a runtime selector and returns its canonical origin without a trailing slash.
func Parse(value string) (string, error) {
	u, err := parseOriginURL(value)
	if err != nil {
		return "", err
	}
	key, ok := originKey(u)
	if !ok {
		return "", errInvalidOrigin
	}
	return key.origin(), nil
}

func parseOriginURL(value string) (*url.URL, error) {
	if strings.ContainsAny(value, "?#%") || strings.ContainsFunc(value, unicode.IsControl) {
		return nil, errInvalidOrigin
	}
	u, err := url.Parse(value)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errInvalidOrigin
	}
	return u, nil
}

// Equal compares the scheme, host and effective port of two URLs. Legacy linker
// URLs may have a base path, which does not change the credential audience.
func Equal(first, second string) bool {
	a, errA := url.Parse(first)
	b, errB := url.Parse(second)
	if errA != nil || errB != nil {
		return false
	}
	return sameOrigin(a, b)
}

type key struct {
	scheme, host, port string
}

func originKey(u *url.URL) (key, bool) {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != schemeHTTP && scheme != schemeHTTPS) || !validHostname(u) || strings.HasSuffix(u.Host, ":") {
		return key{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.String()
	}
	port := u.Port()
	if port == "" {
		port = defaultPort(scheme)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return key{}, false
	}
	return key{scheme: scheme, host: host, port: strconv.FormatUint(number, 10)}, true
}

func sameOrigin(first, second *url.URL) bool {
	a, validA := originKey(first)
	b, validB := originKey(second)
	return validA && validB && a == b
}

func (k key) origin() string {
	host := k.host
	switch {
	case k.port != defaultPort(k.scheme):
		host = net.JoinHostPort(host, k.port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return k.scheme + "://" + host
}

func defaultPort(scheme string) string {
	if scheme == schemeHTTPS {
		return "443"
	}
	return "80"
}

func validHostname(u *url.URL) bool {
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		address, err := netip.ParseAddr(host)
		return err == nil && address.Is6() && address.Zone() == ""
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	// Single-label Docker Compose service names can contain underscores.
	for _, label := range labels {
		if !validDNSLabel(label, len(labels) == 1) {
			return false
		}
	}
	return true
}

func validDNSLabel(label string, allowUnderscore bool) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	allowed := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
	if allowUnderscore {
		allowed += "_"
	}
	for _, char := range label {
		if !strings.ContainsRune(allowed, char) {
			return false
		}
	}
	return true
}

// IsLocalHost reports whether the hostname is allowed for development HTTP.
// Local test stacks also use single-label Docker Compose service names.
func IsLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		if strings.HasSuffix(host, ".localhost") {
			return true
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return false
		}
		return !strings.Contains(host, ".")
	}
}
