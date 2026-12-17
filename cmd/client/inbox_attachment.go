// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
	dp "github.com/fortunnels/client/internal/dataplane"
	"github.com/fortunnels/client/internal/support"
)

var (
	errInboxTargetChanged = errors.New("the saved inbox protocol or target changed; restart the client to confirm it")
	errInboxInterrupted   = errors.New("inbox attachment interrupted before readiness")
)

func runInboxAttachment(cfg *config.Config) error {
	httpClient, bearer, csrf, err := auth.SetupAuthentication(cfg)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client := ctrl.NewInboxAttachmentClient(cfg.ServerURL, httpClient, bearer, csrf)
	client.ClientVersion = version
	client.Notices = ctrl.NewClientNotices(cfg.ServerURL, version)
	watch := &tunnelWatch{cfg: cfg, id: cfg.TunnelID, client: httpClient, bearer: bearer}
	return serveInboxAttachment(ctx, client, watch, ctrl.StdOutput{})
}

type inboxAttachment struct {
	attach           func(context.Context, string) (*ctrl.InboxAttachment, error)
	selection        config.TunnelSelection
	protocol, target string
	publicURL        string
}

func (a *inboxAttachment) grant(ctx context.Context) (http.Header, bool, error) {
	grant, err := a.attach(ctx, a.selection.TunnelID)
	if err != nil {
		return nil, ctrl.IsAttachmentRetryable(err), err
	}
	protocol, target, err := a.selection.ResolveInboxTarget(grant.Tunnel.Protocol, grant.Tunnel.TargetAddr)
	if err != nil {
		return nil, false, err
	}
	if a.target == "" {
		a.publicURL, a.protocol, a.target = grant.Tunnel.PublicURL, protocol, target
	} else if protocol != a.protocol || target != a.target {
		return nil, false, errInboxTargetChanged
	}
	return grant.Headers, false, nil
}

func serveInboxAttachment(ctx context.Context, client *ctrl.InboxAttachmentClient, watch *tunnelWatch, out ctrl.Output) error {
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	terminal := ctrl.NewTerminalCoordinator(nil, cancel)
	cfg := *watch.cfg
	attachment := inboxAttachment{attach: client.Attach, selection: cfg.TunnelSelection}
	incoming := incomingTunnel(&cfg, &ctrl.TunnelResponse{ID: watch.id}, "")
	manager := dp.NewInboxAttachmentManager(incoming, cfg.RuntimeSettings(), attachment.grant)
	defer manager.Close()
	manager.SetLifecycleHandler(tunnelLifecycleSignal(terminal, cfg.ServerURL))
	if _, err := manager.EnsureSessionContext(serveCtx); err != nil {
		if terminal.Err() != nil {
			return terminal.ExitError()
		}
		if ctx.Err() != nil {
			return errInboxInterrupted
		}
		return err
	}
	out.Printf("%sWebhook inbox attached successfully!\n%sPublic URL: %s\n%sTunnel ID: %s\n",
		support.TerminalEmoji("✅ "), support.TerminalEmoji("🔗 "), support.SanitizeTerminalText(attachment.publicURL),
		support.TerminalEmoji("🆔 "), watch.id)
	cfg.Protocol, cfg.TargetAddr = attachment.protocol, attachment.target
	incoming.Manager, incoming.Target = manager, cfg.TargetAddr
	watchTunnel(serveCtx, terminal, watch, client.Notices)
	return waitForProtocol(serveCtx, terminal, serveIncomingTunnel(serveCtx, terminal, &cfg, incoming), serveExit{})
}
