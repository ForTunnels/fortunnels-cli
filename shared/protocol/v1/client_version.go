package v1

import "strings"

// ClientVersionHeader carries the optional CLI build version on tunnel creation.
const ClientVersionHeader = "X-Fortunnels-Client-Version"

// ValidClientVersion reports whether version is a bounded ASCII build identifier.
func ValidClientVersion(version string) bool {
	const allowed = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.+_-"
	return version != "" && len(version) <= 64 && !strings.ContainsFunc(version, func(c rune) bool {
		return !strings.ContainsRune(allowed, c)
	})
}
