// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestSaveAuthtokenKeepsUnrelatedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortunnels.yml")
	existing := "version: 3\nregion: eu\nagent:\n  authtoken: old-token\n  label: laptop\n  server_url: https://alternate.example/\n"
	require.NoError(t, os.WriteFile(path, []byte(existing), 0o600))

	require.NoError(t, SaveAuthtoken(path, "ft_new_token"))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &got))
	assert.Equal(t, "eu", got["region"])
	assert.Equal(t, 3, got["version"])
	agent, ok := got["agent"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "ft_new_token", agent["authtoken"])
	assert.Equal(t, "laptop", agent["label"])
	assert.Equal(t, "https://alternate.example/", agent["server_url"])
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestSaveAuthtokenPreservesUnparsableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortunnels.yml")
	original := []byte("{{ not yaml")
	require.NoError(t, os.WriteFile(path, original, 0o600))

	require.Error(t, SaveAuthtoken(path, "ft_tok"))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, got)
}

func TestSaveAuthtokenPreservesYAMLAnchors(t *testing.T) {
	for _, tt := range []struct {
		name        string
		content     string
		customKey   string
		customValue any
	}{
		{
			name:        "endpoint alias",
			content:     "version: 3\nendpoint: &endpoint https://alternate.example/\nagent:\n  server_url: *endpoint\n",
			customKey:   "endpoint",
			customValue: "https://alternate.example/",
		},
		{
			name:        "other setting uses agent anchor",
			content:     "version: 3\nagent: &profile\n  server_url: &endpoint https://alternate.example/\n  authtoken: old\nstandby: *profile\n",
			customKey:   "standby",
			customValue: map[string]any{"server_url": "https://alternate.example/", "authtoken": "old"},
		},
		{
			name:        "inherited agent",
			content:     "version: 3\nprofile: &profile\n  agent:\n    server_url: https://alternate.example/\n<<: *profile\n",
			customKey:   "profile",
			customValue: map[string]any{"agent": map[string]any{"server_url": "https://alternate.example/"}},
		},
		{
			name:        "anchor name reused between definition and agent",
			content:     "version: 3\nprofile: &profile\n  server_url: &endpoint https://alternate.example/\nother: &endpoint https://different.example/\nagent: *profile\n",
			customKey:   "other",
			customValue: "https://different.example/",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fortunnels.yml")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))
			require.NoError(t, SaveAuthtoken(path, "new"))

			cfg, err := LoadFileConfig(path)
			require.NoError(t, err)
			origin, err := cfg.ServerOrigin()
			require.NoError(t, err)
			require.Equal(t, "https://alternate.example", origin)
			require.Equal(t, "new", cfg.Agent.Authtoken)
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, yaml.Unmarshal(raw, &fields))
			require.Equal(t, tt.customValue, fields[tt.customKey])
		})
	}
}
