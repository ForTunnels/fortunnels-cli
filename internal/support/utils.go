// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package support

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/term"
)

// isBenignCopyError returns true for normal connection close conditions
// to avoid noisy logs when bridging half-closed TCP streams.
func IsBenignCopyError(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	if strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "closed pipe") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "stream closed") {
		return true
	}
	return false
}

// GetEnvTrimmed returns a trimmed environment variable value or empty string.
func GetEnvTrimmed(name string) string {
	if v := os.Getenv(name); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

const maxSecretSize = 64 * 1024

// ReadSecretFile reads a secret from a file and trims whitespace.
func ReadSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errors.New("secret file is empty")
	}
	if len(secret) > maxSecretSize {
		return "", errors.New("secret file is too large")
	}
	return secret, nil
}

// ReadSecretStdin reads a hidden line from a terminal, or reads other stdin to EOF.
func ReadSecretStdin(label string) (string, error) {
	var data []byte
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		data, err = readTerminalSecret(label)
	} else {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, maxSecretSize+1))
	}
	if err != nil {
		return "", fmt.Errorf("read %s from stdin: %w", label, err)
	}
	if len(data) > maxSecretSize {
		return "", fmt.Errorf("%s from stdin is too large", label)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("%s from stdin is empty", label)
	}
	return secret, nil
}

func readTerminalSecret(label string) (data []byte, err error) {
	fd := int(os.Stdin.Fd())
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupts)
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, term.Restore(fd, state)) }()
	defer func() { _, _ = fmt.Fprint(os.Stderr, "\r\n") }()
	prompt := label
	if label == "pass" {
		prompt = "Password"
	}
	if _, err := fmt.Fprintf(os.Stderr, "%s: ", prompt); err != nil {
		return nil, err
	}
	type result struct {
		data []byte
		err  error
	}
	completed := make(chan result, 1)
	go func() {
		// This reader never changes terminal mode, including after cancellation.
		data, err := readTerminalSecretLine(os.Stdin)
		completed <- result{data: data, err: err}
	}()
	select {
	case read := <-completed:
		return read.data, read.err
	case <-interrupts:
		// CLI parsing exits on this error. Restore terminal echo before returning.
		return nil, errors.New("secret entry interrupted")
	}
}

func readTerminalSecretLine(input io.Reader) ([]byte, error) {
	data := make([]byte, 0, 64)
	overflow := false
	var next [1]byte
	for {
		if _, err := io.ReadFull(input, next[:]); err != nil {
			if overflow {
				return data, nil
			}
			return nil, err
		}
		switch next[0] {
		case '\r', '\n', 4: // Enter or Ctrl+D
			return data, nil
		case 3: // Ctrl+C is delivered as input in raw terminal mode.
			return nil, errors.New("secret entry interrupted")
		case 8, 127: // Backspace / Delete
			if !overflow && len(data) > 0 {
				_, size := utf8.DecodeLastRune(data)
				data = data[:len(data)-size]
			}
		case 21: // Ctrl+U clears the current line.
			data = data[:0]
			overflow = false
		default:
			if overflow {
				continue
			}
			data = append(data, next[0])
			if len(data) > maxSecretSize {
				// Retain a sentinel, then drain the line before restoring echo.
				overflow = true
			}
		}
	}
}

// parsePort parses port from string, accepts forms like 8000 or :8000
func ParsePort(s string) string {
	if s == "" {
		return ""
	}
	// accept forms like 8000 or :8000
	s = strings.TrimPrefix(s, ":")
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return ""
		}
	}
	return s
}

// toUint32Size converts int to uint32 with size validation
func ToUint32Size(n int) (uint32, error) {
	return toUintSize[uint32](n, int64(math.MaxUint32), "uint32")
}

// toUint16Size converts int to uint16 with size validation
func ToUint16Size(n int) (uint16, error) {
	return toUintSize[uint16](n, int64(math.MaxUint16), "uint16")
}

// toUintSize is a generic helper for uint size validation
func toUintSize[T ~uint16 | ~uint32](n int, limit int64, label string) (T, error) {
	if n < 0 {
		return 0, fmt.Errorf("value exceeds %s range: %d", label, n)
	}
	// Compare directly when limit fits in int to avoid unnecessary int64 conversion
	// For uint16: limit is math.MaxUint16 (65535), which always fits in int
	// For uint32: limit is math.MaxUint32 (4294967295), which fits in int on 64-bit systems
	// On 32-bit systems, if limit > math.MaxInt, we need int64 comparison
	if limit <= int64(math.MaxInt) {
		if n > int(limit) {
			return 0, fmt.Errorf("value exceeds %s range: %d", label, n)
		}
	} else {
		// limit doesn't fit in int (only possible on 32-bit systems with uint32)
		// but n (int) can't exceed limit in this case, so this branch is safe
		if int64(n) > limit {
			return 0, fmt.Errorf("value exceeds %s range: %d", label, n)
		}
	}
	return T(n), nil
}
