// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/internal/serverorigin"
	"github.com/fortunnels/client/internal/support"
	"github.com/fortunnels/client/internal/webhookapi"
)

var (
	errWebhookURLConflict = errors.New("use either --api-url or --server for a webhook command")
	errWebhookToken       = errors.New("no API token: pass --api-token or set " + envWebhookToken)
	errWebhookAmbient     = errors.New("use --api-token or repeat --server to authorize " + envWebhookToken + " for the server in agent.server_url")
)

// webhookFlags holds the shared API connection flags.
type webhookFlags struct {
	apiToken, apiURL, server string
}

func (f *webhookFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.apiToken, "api-token", "", "webhook-test API token (or "+envWebhookToken+")")
	fs.StringVar(&f.server, "server", "", "ForTunnels server origin (HTTP or HTTPS)")
	// Keep the legacy API URL available to existing scripts.
	fs.StringVar(&f.apiURL, "api-url", "", "legacy webhook API base URL")
	fs.Usage = func() {
		public := flag.NewFlagSet(fs.Name(), flag.ContinueOnError)
		public.SetOutput(fs.Output())
		fs.VisitAll(func(option *flag.Flag) {
			if option.Name != "api-url" {
				public.Var(option.Value, option.Name, option.Usage)
				public.Lookup(option.Name).DefValue = option.DefValue
			}
		})
		public.Usage()
	}
}

type webhookDestination struct {
	baseURL        string
	selectedOrigin bool
	restrictToken  bool
}

func (f *webhookFlags) client(fs *flag.FlagSet) (*webhookapi.Client, error) {
	destination, err := f.destination(fs)
	if err != nil {
		return nil, err
	}
	token, err := f.apiBearer(destination.restrictToken)
	if err != nil {
		return nil, err
	}
	if destination.selectedOrigin {
		return webhookapi.NewOriginWebhookClient(destination.baseURL, token), nil
	}
	return webhookapi.NewWebhookClient(destination.baseURL, token), nil
}

func (f *webhookFlags) destination(fs *flag.FlagSet) (webhookDestination, error) {
	apiURLSet, serverSet := webhookURLFlags(fs)
	switch {
	case apiURLSet && serverSet:
		return webhookDestination{}, errWebhookURLConflict
	case apiURLSet:
		return dedicatedWebhookDestination(f.apiURL)
	case serverSet:
		origin, err := serverorigin.Parse(f.server)
		if err != nil {
			return webhookDestination{}, fmt.Errorf("--server: %w", err)
		}
		return webhookDestination{baseURL: origin, selectedOrigin: true}, nil
	default:
		if configuredAPI := strings.TrimSpace(os.Getenv(envAPIURL)); configuredAPI != "" {
			return dedicatedWebhookDestination(configuredAPI)
		}
		return profileWebhookDestination()
	}
}

func webhookURLFlags(fs *flag.FlagSet) (apiURL, server bool) {
	fs.Visit(func(f *flag.Flag) {
		apiURL = apiURL || f.Name == "api-url"
		server = server || f.Name == "server"
	})
	return apiURL, server
}

func dedicatedWebhookDestination(raw string) (webhookDestination, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(raw), "/")
	if baseURL == "" {
		baseURL = webhookapi.DefaultBaseURL
	}
	if err := config.ValidateHTTPSOrLocalHTTPURL(baseURL); err != nil {
		return webhookDestination{}, fmt.Errorf("invalid API URL (--api-url or %s): %w", envAPIURL, err)
	}
	return webhookDestination{baseURL: baseURL}, nil
}

func profileWebhookDestination() (webhookDestination, error) {
	profile, err := config.LoadRuntimeFileConfig()
	if err != nil {
		return webhookDestination{}, err
	}
	origin, err := profile.ServerOrigin()
	if err != nil {
		return webhookDestination{}, err
	}
	if origin == "" {
		return webhookDestination{baseURL: webhookapi.DefaultBaseURL}, nil
	}
	return webhookDestination{baseURL: origin, selectedOrigin: true, restrictToken: !serverorigin.Equal(origin, webhookapi.DefaultBaseURL)}, nil
}

func (f *webhookFlags) apiBearer(restrictAmbient bool) (string, error) {
	if token := strings.TrimSpace(f.apiToken); token != "" {
		fmt.Fprintf(os.Stderr, "%s--api-token was provided via CLI and is visible to other local users in process listings and shell history; prefer %s\n", support.TerminalEmoji("⚠️  "), envWebhookToken)
		return token, nil
	}
	token := strings.TrimSpace(os.Getenv(envWebhookToken))
	if token == "" {
		return "", errWebhookToken
	}
	if restrictAmbient {
		return "", errWebhookAmbient
	}
	return token, nil
}
