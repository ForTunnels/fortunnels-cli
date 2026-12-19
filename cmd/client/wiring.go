// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
	dp "github.com/fortunnels/client/internal/dataplane"
)

// authOptionsForCLI adapts parsed CLI configuration for the auth package.
func authOptionsForCLI(cfg *config.Config) auth.ClientOptions {
	return auth.ClientOptions{
		ServerURL:             cfg.ServerURL,
		Login:                 cfg.Login,
		Password:              cfg.Password,
		Token:                 cfg.Token,
		TokenFlagProvided:     cfg.TokenFlagProvided,
		TokenFromConfigFile:   cfg.TokenFromConfigFile,
		RuntimeServerSelected: cfg.RuntimeServerSelected,
	}
}

func credentialSourceForCLI(cfg *config.Config, bearer string) auth.CredentialSource {
	source := auth.CredentialSource{Bearer: bearer, FromConfigFile: cfg.TokenFromConfigFile}
	if cfg.TokenFromConfigFile {
		source.ConfigPath = configPathHint()
	}
	return source
}

func configPathHint() string {
	path, err := config.DefaultConfigPath()
	if err != nil {
		return "fortunnels.yml"
	}
	return path
}

// dataPlaneSettings adapts parsed CLI configuration for data-plane transport.
func dataPlaneSettings(cfg *config.Config) dp.RuntimeSettings {
	var settings dp.RuntimeSettings
	settings.PingInterval = cfg.PingInterval
	settings.PingTimeout = cfg.PingTimeout
	settings.SmuxKeepAliveInterval = cfg.SmuxInterval
	settings.SmuxKeepAliveTimeout = cfg.SmuxTimeout
	settings.QUICPort = cfg.QUICPort
	settings.DTLSPort = cfg.DTLSPort
	settings.TransportCAPath = cfg.TransportCAPath
	return settings
}

// watchSettings adapts parsed CLI configuration for control-plane watching.
func watchSettings(cfg *config.Config) ctrl.WatchSettings {
	return ctrl.WatchSettings{
		PingInterval:  cfg.PingInterval,
		PingTimeout:   cfg.PingTimeout,
		WatchInterval: cfg.WatchInterval,
	}
}

// encryptionSettings adapts parsed CLI configuration for stream encryption.
func encryptionSettings(cfg *config.Config) dp.EncryptionSettings {
	return dp.EncryptionSettings{
		Enabled:   cfg.Encrypt,
		RequireV2: cfg.EncryptRequireV2,
		PSK:       cfg.PSK,
	}
}

// reconnectBackoff adapts parsed CLI configuration for reconnect delays.
func reconnectBackoff(cfg *config.Config) dp.ReconnectBackoff {
	return dp.ReconnectBackoff{Initial: cfg.BackoffInitial, Max: cfg.BackoffMax}
}
