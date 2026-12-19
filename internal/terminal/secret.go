// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package terminal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/term"
)

const maxSecretSize = 64 * 1024

var (
	errSecretFileEmpty        = errors.New("secret file is empty")
	errSecretFileTooLarge     = errors.New("secret file is too large")
	errSecretTooLarge         = errors.New("from stdin is too large")
	errSecretEmpty            = errors.New("from stdin is empty")
	errSecretEntryInterrupted = errors.New("secret entry interrupted")
)

// ReadSecretFile reads a secret from a file and trims whitespace.
func ReadSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errSecretFileEmpty
	}
	if len(secret) > maxSecretSize {
		return "", errSecretFileTooLarge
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
		return "", fmt.Errorf("%s %w", label, errSecretTooLarge)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("%s %w", label, errSecretEmpty)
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
		return nil, errSecretEntryInterrupted
	}
}

type secretLine struct {
	data     []byte
	overflow bool
}

func readTerminalSecretLine(input io.Reader) ([]byte, error) {
	line := secretLine{data: make([]byte, 0, 64)}
	var next [1]byte
	for {
		if _, err := io.ReadFull(input, next[:]); err != nil {
			if line.overflow {
				return line.data, nil
			}
			return nil, err
		}
		done, err := line.consumeByte(next[0])
		if err != nil {
			return nil, err
		}
		if done {
			return line.data, nil
		}
	}
}

func (l *secretLine) consumeByte(b byte) (done bool, err error) {
	switch b {
	case '\r', '\n', 4: // Enter or Ctrl+D
		return true, nil
	case 3: // Ctrl+C is delivered as input in raw terminal mode.
		return true, errSecretEntryInterrupted
	case 8, 127: // Backspace / Delete
		l.backspace()
		return false, nil
	case 21: // Ctrl+U clears the current line.
		l.clear()
		return false, nil
	default:
		l.appendByte(b)
		return false, nil
	}
}

func (l *secretLine) backspace() {
	if l.overflow || len(l.data) == 0 {
		return
	}
	_, size := utf8.DecodeLastRune(l.data)
	l.data = l.data[:len(l.data)-size]
}

func (l *secretLine) clear() {
	l.data = l.data[:0]
	l.overflow = false
}

func (l *secretLine) appendByte(b byte) {
	if l.overflow {
		return
	}
	l.data = append(l.data, b)
	if len(l.data) > maxSecretSize {
		// Retain a sentinel, then drain the line before restoring echo.
		l.overflow = true
	}
}
