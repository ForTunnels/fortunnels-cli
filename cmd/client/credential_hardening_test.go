// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fortunnels/client/internal/config"
)

func TestWebhookRejectsCleartextRemoteAPIURL(t *testing.T) {
	for _, source := range []string{"flag", "env"} {
		t.Run(source, func(t *testing.T) {
			args := []string{"events", "list", "--api-token", "secret-token", "--endpoint", "ep-1"}
			if source == "flag" {
				args = append(args, "--api-url", "http://some-host.example")
			} else {
				t.Setenv(envAPIURL, "http://some-host.example")
			}

			code, out, errOut := captureCLI(t, args...)

			assert.Equal(t, exitError, code)
			assert.Contains(t, errOut, "invalid API URL")
			assert.NotContains(t, out+errOut, "secret-token")
		})
	}
}

func TestWebhookWarnsAboutAPITokenFlag(t *testing.T) {
	url := newWebhookTestEnv(t, &webhookTestServer{})

	code, _, errOut := captureCLI(t, "events", "list", "--api-url", url, "--api-token", "test-token", "--endpoint", "ep-1")

	require.Equal(t, exitOK, code)
	assert.Contains(t, errOut, "--api-token was provided via CLI")
	assert.NotContains(t, errOut, "test-token")
}

func TestRunConfigAddAuthtokenFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fortunnels.yml")
	t.Setenv("FORTUNNELS_CONFIG", path)
	tokenFile := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("ft_file_token\n"), 0o600))

	require.Equal(t, 0, runConfigAddAuthtoken([]string{"--file", tokenFile}))

	fc, err := config.LoadFileConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "ft_file_token", fc.Agent.Authtoken)
}

func TestRunConfigAddAuthtokenFromStdin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fortunnels.yml")
	t.Setenv("FORTUNNELS_CONFIG", path)
	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString("ft_stdin_token\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldStdin })

	require.Equal(t, 0, runConfigAddAuthtoken([]string{"--stdin"}))

	fc, err := config.LoadFileConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "ft_stdin_token", fc.Agent.Authtoken)
}

func TestRunConfigAddAuthtokenRejectsAmbiguousSources(t *testing.T) {
	t.Setenv("FORTUNNELS_CONFIG", filepath.Join(t.TempDir(), "fortunnels.yml"))
	for _, args := range [][]string{
		{"--stdin", "ft_token"},
		{"--file", "token", "--stdin"},
		{"ft_one", "ft_two"},
		{"--unknown"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			assert.Equal(t, 2, runConfigAddAuthtoken(args))
		})
	}
}
