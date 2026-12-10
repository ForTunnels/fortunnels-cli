// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/fortunnels/client/internal/support"
)

type secretFlagSet struct {
	login        bool
	token        bool
	password     bool
	psk          bool
	dpAuthToken  bool
	dpAuthSecret bool
}

func detectFlagOverrides(fs *flag.FlagSet) (localProvided, protocolProvided bool, secrets secretFlagSet) {
	provided := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { provided[f.Name] = true })

	secrets = secretFlagSet{
		login:        provided["login"],
		token:        provided["token"],
		password:     provided["pass"],
		psk:          provided["psk"],
		dpAuthToken:  provided["dp-auth-token"],
		dpAuthSecret: provided["dp-auth-secret"],
	}
	return provided["local"], provided["protocol"], secrets
}

type secretSource struct {
	label     string
	value     *string
	file      *string
	fromStdin *bool
	envVar    string
	ambient   bool
}

func applySecretSources(cfg *Config, restrictAmbient bool) error {
	sources := []secretSource{
		{
			label:     "token",
			value:     &cfg.Token,
			file:      &cfg.TokenFile,
			fromStdin: &cfg.TokenFromStdin,
			envVar:    "FORTUNNELS_TOKEN",
		},
		{
			label:     "pass",
			value:     &cfg.Password,
			file:      &cfg.PasswordFile,
			fromStdin: &cfg.PasswordFromStdin,
			envVar:    "FORTUNNELS_PASSWORD",
		},
		{
			label:     "psk",
			value:     &cfg.PSK,
			file:      &cfg.PSKFile,
			fromStdin: &cfg.PSKFromStdin,
			envVar:    "FORTUNNELS_PSK",
		},
		{
			label:     "dp-auth-token",
			value:     &cfg.DPAuthToken,
			file:      &cfg.DPAuthTokenFile,
			fromStdin: &cfg.DPAuthTokenFromStdin,
			envVar:    "FORTUNNELS_DP_AUTH_TOKEN",
		},
		{
			label:     "dp-auth-secret",
			value:     &cfg.DPAuthSecret,
			file:      &cfg.DPAuthSecretFile,
			fromStdin: &cfg.DPAuthSecretFromStdin,
			envVar:    "FORTUNNELS_DP_AUTH_SECRET",
		},
	}

	if err := ensureSingleStdinSource(sources); err != nil {
		return err
	}
	for i := range sources {
		if err := applySecretSource(&sources[i]); err != nil {
			return err
		}
	}
	if restrictAmbient {
		return rejectAmbientSecrets(cfg, sources)
	}
	return nil
}

var errMultipleStdinSources = errors.New("only one --*-stdin option can be used at a time")

func ensureSingleStdinSource(sources []secretSource) error {
	var stdinFlags []string
	for _, src := range sources {
		if src.fromStdin != nil && *src.fromStdin {
			stdinFlags = append(stdinFlags, src.label)
		}
	}
	if len(stdinFlags) > 1 {
		return fmt.Errorf("%w: %s", errMultipleStdinSources, strings.Join(stdinFlags, ", "))
	}
	return nil
}

func applySecretSource(source *secretSource) error {
	if source == nil || source.value == nil {
		return nil
	}
	if *source.value != "" {
		return nil
	}
	if source.file != nil && *source.file != "" {
		secret, err := support.ReadSecretFile(*source.file)
		if err != nil {
			return err
		}
		*source.value = secret
		return nil
	}
	if source.fromStdin != nil && *source.fromStdin {
		secret, err := support.ReadSecretStdin(source.label)
		if err != nil {
			return err
		}
		*source.value = secret
		return nil
	}
	*source.value = support.GetEnvTrimmed(source.envVar)
	source.ambient = *source.value != ""
	return nil
}

func rejectAmbientSecrets(cfg *Config, sources []secretSource) error {
	loginSelected := strings.TrimSpace(cfg.Login) != "" && strings.TrimSpace(cfg.Password) != "" &&
		!(cfg.TokenFlagProvided && strings.TrimSpace(cfg.Token) != "")
	selected := map[string]bool{
		"token":          !loginSelected,
		"pass":           loginSelected,
		"psk":            cfg.Encrypt,
		"dp-auth-token":  true,
		"dp-auth-secret": strings.TrimSpace(cfg.DPAuthToken) == "",
	}
	for _, source := range sources {
		if source.ambient && selected[source.label] {
			return fmt.Errorf("%w: repeat --server or use an explicit secret source instead of %s", errAmbientServerCredential, source.envVar)
		}
	}
	return nil
}
