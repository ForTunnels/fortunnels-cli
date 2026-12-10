// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/fortunnels/client/internal/config"
	ctrlTunnel "github.com/fortunnels/client/internal/control"
	"github.com/fortunnels/client/internal/support"
)

func TestParsePortAndLooksLikeHostPort(t *testing.T) {
	cases := []struct {
		in       string
		port     string
		hostPort string
	}{
		{"8000", "8000", ""},
		{":9000", "9000", ""},
		{"127.0.0.1:8080", "", "127.0.0.1:8080"},
		{"localhost:3000", "", "localhost:3000"},
		{"bad:value", "", ""},
		{"abc", "", ""},
	}
	for _, c := range cases {
		if p := support.ParsePort(c.in); p != c.port {
			t.Fatalf("parsePort(%q)=%q want %q", c.in, p, c.port)
		}
		if got := support.LooksLikeHostPort(c.in); (got && c.hostPort == "") || (!got && c.hostPort != "") {
			t.Fatalf("looksLikeHostPort(%q) unexpected result", c.in)
		}
	}
}

func TestPrintTunnelInfo(t *testing.T) {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	tun := &ctrlTunnel.TunnelResponse{
		ID:         "tid",
		UserID:     100,
		TargetAddr: "127.0.0.1:8000",
		PublicURL:  "http://pub",
		Status:     "active",
	}
	ctrlTunnel.PrintTunnelInfo("http://localhost:8080", tun)

	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	out := buf.String()

	if !strings.Contains(out, "Tunnel created successfully") {
		t.Fatalf("expected success message in output, got: %s", out)
	}
	if !strings.Contains(out, "http://pub") {
		t.Fatalf("expected public URL in output, got: %s", out)
	}
	if !strings.Contains(out, "tid") {
		t.Fatalf("expected tunnel ID in output, got: %s", out)
	}
}

func TestParseUsesEnvSecrets(t *testing.T) {
	oldArgs := os.Args
	oldFlag := flag.CommandLine
	defer func() {
		os.Args = oldArgs
		flag.CommandLine = oldFlag
	}()

	flag.CommandLine = flag.NewFlagSet("client", flag.ContinueOnError)
	os.Args = []string{"client"}
	t.Setenv("FORTUNNELS_TOKEN", "env-token")

	cfg, err := config.Parse()
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.Token != "env-token" {
		t.Fatalf("Token = %q, want %q", cfg.Token, "env-token")
	}
}

func TestParseConfig_ValidationFailureReturnsExitCode2(t *testing.T) {
	oldArgs := os.Args
	oldFlag := flag.CommandLine
	defer func() {
		os.Args = oldArgs
		flag.CommandLine = oldFlag
	}()

	flag.CommandLine = flag.NewFlagSet("client", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = []string{"client", "-protocol", "tcp", "-local", "127.0.0.1:8080", "-ping-interval", "90s"}

	cfg, err := parseConfig()
	if cfg != nil {
		t.Fatalf("parseConfig() config = %#v, want nil", cfg)
	}
	var codeErr *exitCodeError
	if !errors.As(err, &codeErr) {
		t.Fatalf("parseConfig() error = %v, want exitCodeError", err)
	}
	if codeErr.code != 2 {
		t.Fatalf("exit code = %d, want 2", codeErr.code)
	}
	if got := exitCodeFor(err); got != 2 {
		t.Fatalf("exitCodeFor() = %d, want 2", got)
	}
	if got, want := err.Error(), support.TerminalEmoji("❌ ")+errors.Unwrap(codeErr.err).Error(); got != want {
		t.Fatalf("validation error = %q, want %q", got, want)
	}
}

func TestParseConfig_TargetValidationReturnsExitCode2(t *testing.T) {
	oldArgs, oldFlag := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlag })
	for _, args := range [][]string{
		{"tcp", "65536"},
		{"-protocol", "tcp", "-local", "localhost:65536"},
		{"tcp", "[2001:db8::gg]:8000"},
		{"-protocol", "tcp", "-local", "[2001:db8::gg]:8000"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			flag.CommandLine = flag.NewFlagSet("client", flag.ContinueOnError)
			flag.CommandLine.SetOutput(io.Discard)
			os.Args = append([]string{"client"}, args...)

			_, err := parseConfig()
			if got := exitCodeFor(err); got != 2 || !config.IsTargetValidationError(err) {
				t.Fatalf("parseConfig() exit=%d error=%v, want target validation error with exit 2", got, err)
			}
		})
	}
}
