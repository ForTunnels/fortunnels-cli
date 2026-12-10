// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	fileConfigVersion     = 3
	fileConfigName        = "fortunnels.yml"
	envConfigPath         = "FORTUNNELS_CONFIG"
	errMsgConfigVersion   = "config version must be 3"
	errMsgConfigAuthtoken = "agent.authtoken is required" // user-facing validation message, not a secret
	goosWindows           = "windows"
)

// FileConfig is the on-disk fortunnels.yml schema (version 3).
type FileConfig struct {
	Version int                  `yaml:"version"`
	Agent   AgentConfig          `yaml:"agent"`
	Extra   map[string]yaml.Node `yaml:",inline"`
}

// AgentConfig is the agent section of fortunnels.yml.
type AgentConfig struct {
	Authtoken string               `yaml:"authtoken"`
	ServerURL yaml.Node            `yaml:"server_url,omitempty"`
	Extra     map[string]yaml.Node `yaml:",inline"`
}

// DefaultConfigPath returns the platform default config file path.
// FORTUNNELS_CONFIG overrides when set.
func DefaultConfigPath() (string, error) {
	if v := strings.TrimSpace(os.Getenv(envConfigPath)); v != "" {
		return v, nil
	}
	base, err := userConfigBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "fortunnels", fileConfigName), nil
}

func userConfigBaseDir() (string, error) {
	if runtime.GOOS == goosWindows {
		local := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if local == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return local, nil
	}
	return os.UserConfigDir()
}

// LoadFileConfig reads and parses fortunnels.yml at path.
func LoadFileConfig(path string) (*FileConfig, error) {
	fc, _, err := readFileConfig(path, false)
	return fc, err
}

var errParseFileConfig = errors.New("could not parse fortunnels.yml")

// ValidateFileConfig checks schema requirements for ngrok-style config check.
func ValidateFileConfig(c *FileConfig) error {
	if c == nil {
		return errors.New("config is nil")
	}
	if c.Version != fileConfigVersion {
		return fmt.Errorf("%s (got %d)", errMsgConfigVersion, c.Version)
	}
	origin, err := c.ServerOrigin()
	if err != nil {
		return err
	}
	if origin == "" && strings.TrimSpace(c.Agent.Authtoken) == "" {
		return errors.New(errMsgConfigAuthtoken)
	}
	return nil
}

// SaveAuthtoken writes or merges authtoken into fortunnels.yml with secure permissions.
func SaveAuthtoken(path, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("authtoken is empty")
	}
	fc, doc, err := readFileConfig(path, true)
	if err != nil {
		return err
	}
	if _, originErr := fc.ServerOrigin(); originErr != nil {
		return originErr
	}
	if dirErr := secureConfigDir(filepath.Dir(path)); dirErr != nil {
		return dirErr
	}
	out, err := marshalConfigAuthtoken(doc, token)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := path + ".tmp"
	if err := writeOwnerOnlyFile(tmp, out); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// secureConfigDir creates a missing config directory owner-only. An existing
// directory keeps its mode: the token file itself is always written 0600, and
// a directory mode change would need a security-scanner exception.
func secureConfigDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	return nil
}

// writeOwnerOnlyFile writes data to a freshly created 0600 file. os.WriteFile
// keeps the mode of an existing file, so a stale world-readable temp file is
// removed first, and O_EXCL refuses a file or symlink planted in between.
func writeOwnerOnlyFile(name string, data []byte) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// AuthtokenFromFile loads agent.authtoken from the default config path when present.
func AuthtokenFromFile() string {
	path, err := DefaultConfigPath()
	if err != nil {
		return ""
	}
	fc, err := LoadFileConfig(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(fc.Agent.Authtoken)
}

// LoadRuntimeFileConfig reads the optional runtime configuration once.
func LoadRuntimeFileConfig() (*FileConfig, error) {
	// An explicit FORTUNNELS_CONFIG resolves without a user config directory.
	// Without either path, there is no optional runtime profile to read.
	path, err := DefaultConfigPath()
	if path == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	fc, _, err := readFileConfig(path, true)
	return fc, err
}

func readFileConfig(path string, optional bool) (*FileConfig, *yaml.Node, error) {
	data, err := os.ReadFile(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil, nil
		}
	}
	if err != nil {
		return nil, nil, err
	}
	doc, err := parseConfigDocument(data)
	if err != nil {
		return nil, nil, err
	}
	var fc FileConfig
	if err := doc.Decode(&fc); err != nil {
		return nil, nil, errParseFileConfig
	}
	return &fc, doc, nil
}
