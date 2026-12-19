// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package tunnelerr

import (
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
)

// IsBenignCopyError returns true for normal connection close conditions
// to avoid noisy logs when bridging half-closed TCP streams.
func IsBenignCopyError(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	for _, fragment := range [...]string{
		"use of closed network connection",
		"closed pipe",
		"broken pipe",
		"connection reset by peer",
		"stream closed",
	} {
		if strings.Contains(msg, fragment) {
			return true
		}
	}
	return false
}

// IsConnRefused returns true if error indicates connection refused
func IsConnRefused(err error) bool {
	if err == nil {
		return false
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if IsConnRefused(uerr.Err) {
			return true
		}
	}
	var op *net.OpError
	if errors.As(err, &op) {
		var se *os.SyscallError
		if errors.As(op.Err, &se) {
			return errors.Is(se.Err, syscall.ECONNREFUSED)
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

// IsDialTimeout returns true if error indicates dial timeout
func IsDialTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}
