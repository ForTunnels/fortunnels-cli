// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"flag"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/fortunnels/client/internal/serverorigin"
)

var (
	errServerSelection         = errors.New("server selection failed")
	errOriginProfileVersion    = errors.New(errMsgConfigVersion + " when agent.server_url is set")
	errInvalidFileOrigin       = errors.New("agent.server_url must be a nonempty URL string")
	errSavedTokenAudience      = errors.New("saved authtoken belongs to a different server; use a separate FORTUNNELS_CONFIG or explicit token/login credentials")
	errAmbientServerCredential = errors.New("ambient credentials cannot be used with an alternate server selected only by agent.server_url")
)

// IsServerSelectionError reports whether the configured destination or its
// credential audience could not be established.
func IsServerSelectionError(err error) bool {
	return errors.Is(err, errServerSelection) || errors.Is(err, errSavedTokenAudience) || errors.Is(err, errAmbientServerCredential)
}

// ServerOrigin returns the canonical profile origin, or an empty string when
// agent.server_url is omitted. Legacy versions can only omit the selector.
func (c *FileConfig) ServerOrigin() (string, error) {
	if c == nil || c.Agent.ServerURL.IsZero() {
		return "", nil
	}
	if c.Version != fileConfigVersion {
		return "", errOriginProfileVersion
	}
	node := &c.Agent.ServerURL
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" || node.Value == "" {
		return "", errInvalidFileOrigin
	}
	origin, err := serverorigin.Parse(node.Value)
	if err != nil {
		return "", fmt.Errorf("agent.server_url: %w", err)
	}
	return origin, nil
}

func applyServerSelection(cfg *Config, fs *flag.FlagSet, server string) error {
	fileCfg, err := LoadRuntimeFileConfig()
	if err != nil {
		return fmt.Errorf("%w: %w", errServerSelection, err)
	}
	profile, err := fileCfg.ServerOrigin()
	if err != nil {
		return fmt.Errorf("%w: %w", errServerSelection, err)
	}
	explicit := explicitServerOrigin{value: server, set: flagWasSet(fs, "server")}
	return resolveServerCredentials(cfg, fileCfg, profile, explicit)
}

type explicitServerOrigin struct {
	value string
	set   bool
}

func resolveServerCredentials(cfg *Config, fileCfg *FileConfig, profile string, explicit explicitServerOrigin) error {
	compiled := cfg.ServerURL
	audience := compiled
	if profile != "" {
		audience = profile
	}
	selected, err := selectServerOrigin(audience, explicit)
	if err != nil {
		return fmt.Errorf("%w: %w", errServerSelection, err)
	}
	cfg.ServerURL = selected
	cfg.RuntimeServerSelected = explicit.set || profile != ""
	restrictAmbient := !explicit.set && profile != "" && !serverorigin.Equal(profile, compiled)
	if err := applySecretSources(cfg, restrictAmbient); err != nil {
		return err
	}
	applyConfigFileAuthtoken(cfg, fileCfg)
	if cfg.TokenFromConfigFile && cfg.RuntimeServerSelected && !serverorigin.Equal(selected, audience) {
		return errSavedTokenAudience
	}
	return nil
}

func selectServerOrigin(audience string, explicit explicitServerOrigin) (string, error) {
	if explicit.set {
		return serverorigin.Parse(explicit.value)
	}
	return audience, ValidateServerURL(audience)
}
