// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

// Command client provides a CLI to create tunnels and test data-plane.
// Modes:
// - HTTP/HTTPS: creates control-plane tunnel and prints usage hints
// - TCP test: establishes WS→smux session and sends parallel echo messages
// - TCP listen: accepts local connections and forwards via smux streams

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/fortunnels/client/internal/auth"
	"github.com/fortunnels/client/internal/config"
	ctrl "github.com/fortunnels/client/internal/control"
	dp "github.com/fortunnels/client/internal/dataplane"
	clierrors "github.com/fortunnels/client/internal/support"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

const (
	protoHTTP  = "http"
	protoHTTPS = "https"
)

var (
	defaultServerURL = "https://fortunnels.ru"
	version          = "dev" // Set via ldflags during build
)

type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }

func (e *exitCodeError) Unwrap() error { return e.err }

func exitCodeFor(err error) int {
	if protocolv1.IsClientRefusal(err) {
		return 42
	}
	var codeErr *exitCodeError
	if errors.As(err, &codeErr) {
		return codeErr.code
	}
	return 1
}

func main() {
	// Check for version flag first
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v" || os.Args[1] == "version") {
		fmt.Printf("fortunnels-client %s\n", version)
		os.Exit(0)
	}

	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(runConfigCommand(os.Args[2:]))
	}

	if args, ok := webhookInvocation(os.Args[1:]); ok {
		os.Exit(runWebhookCommand(args))
	}

	cfg, err := parseConfig()
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(exitCodeFor(err))
	}

	if err := runClientWorkflow(cfg); err != nil {
		writeWorkflowError(os.Stderr, err)
		os.Exit(exitCodeFor(err))
	}
}

func writeWorkflowError(output io.Writer, err error) {
	if err == nil || ctrl.IsReportedTerminalError(err) {
		return
	}
	fmt.Fprintf(output, "%v\n", err)
}

func parseConfig() (*config.Config, error) {
	config.SetDefaultServerURL(defaultServerURL)
	cfg, err := config.Parse()
	if config.IsTargetValidationError(err) || config.IsServerSelectionError(err) {
		return nil, &exitCodeError{code: 2, err: fmt.Errorf("%s%w", clierrors.TerminalEmoji("❌ "), err)}
	}
	if err != nil {
		return nil, err
	}
	if err := config.Validate(cfg); err != nil {
		return nil, &exitCodeError{code: 2, err: fmt.Errorf("%s%w", clierrors.TerminalEmoji("❌ "), err)}
	}
	if cfg.TunnelID != "" {
		return cfg, nil
	}
	if err := ensureHTTPHasTarget(cfg); err != nil {
		return nil, err
	}
	if err := ensureTCPHasTarget(cfg); err != nil {
		return nil, err
	}
	if err := ensureUDPHasTarget(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func runClientWorkflow(cfg *config.Config) error {
	if cfg.TunnelID != "" {
		return runInboxAttachment(cfg)
	}
	fmt.Printf("Creating tunnel for %s://%s\n", cfg.Protocol, cfg.TargetAddr)
	fmt.Printf("Connecting to server: %s\n", cfg.ServerURL)

	httpClient, bearer, csrf, err := auth.SetupAuthentication(cfg)
	if err != nil {
		return fmt.Errorf("%sAuthentication failed: %w", clierrors.TerminalEmoji("❌ "), err)
	}

	request := newCreateRequest(cfg, httpClient, bearer, csrf)
	created, err := createForServing(context.Background(), cfg, request)
	if err != nil {
		return err
	}
	// Keep the same interrupt context across replacement attempts so Ctrl+C
	// also stops a client waiting for its reservation to become available.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveWithReservationRecovery(ctx, cfg, request, created)
}

func createForServing(ctx context.Context, cfg *config.Config, request *ctrl.CreateRequest) (*ctrl.CreatedTunnel, error) {
	created, err := ctrl.CreateTunnelWithRetry(ctx, request, ctrl.DefaultInUseRetry(), nil)
	if err != nil {
		if protocolv1.IsClientRefusal(err) {
			return nil, err
		}
		if authErr := auth.MapCreateTunnelAuthError(err, request.Bearer, cfg.TokenFromConfigFile, cfg.Protocol); authErr != nil {
			return nil, fmt.Errorf("%sAuthentication failed: %w", clierrors.TerminalEmoji("❌ "), authErr)
		}
		return nil, withReservationHint(clierrors.HandleTunnelCreationError(err, cfg.ServerURL, cfg.Protocol, cfg.TargetAddr))
	}
	return created, nil
}

func serveCreatedTunnel(interruptCtx context.Context, cfg *config.Config, request *ctrl.CreateRequest, created *ctrl.CreatedTunnel) error {
	httpClient, bearer, csrf := request.Client, request.Bearer, request.CSRF
	tun := &created.TunnelResponse
	guest := auth.TunnelLooksLikeGuest(auth.TunnelGuestSignals{IsGuest: tun.IsGuest, UserID: tun.UserID})
	cleanup := createdTunnelCleanup(guest, func() {
		ctrl.DeleteTunnelWithClient(interruptCtx, cfg.ServerURL, tun.ID, httpClient, bearer, csrf)
	})
	if err := auth.CheckBearerNotRejectedAsGuest(bearer, cfg.TokenFromConfigFile, auth.TunnelGuestSignals{
		IsGuest: tun.IsGuest, UserID: tun.UserID,
	}, cfg.Protocol); err != nil {
		cleanup()
		return fmt.Errorf("%sAuthentication failed: %w", clierrors.TerminalEmoji("❌ "), err)
	}

	runtime := cfg.RuntimeSettings()
	enc := cfg.EncryptionSettings()
	authToken := auth.ResolveDataPlaneAuth(&auth.DataPlaneAuthInputs{
		TunnelID: tun.ID, Issued: created.DPAuth, TokenFlag: cfg.DPAuthToken, SecretFlag: cfg.DPAuthSecret,
		PSK: cfg.PSK, Encrypt: enc.Enabled,
	})

	ctrl.PrintCreatedTunnel(nil, cfg.ServerURL, created)
	loginUsed := strings.TrimSpace(cfg.Login) != "" && strings.TrimSpace(cfg.Password) != ""
	ctrl.WarnGuestTunnelWithLogin(loginUsed, tun)
	serveCtx, cancelServe := context.WithCancel(interruptCtx)
	defer cancelServe()
	terminal := ctrl.NewTerminalCoordinator(nil, cancelServe)
	watch := &tunnelWatch{cfg: cfg, id: tun.ID, client: httpClient, bearer: bearer}
	if request.URL != "" && !guest {
		watch.reservedURL = tun.PublicURL
		watch.ownerID = tun.UserID
	}
	watchTunnel(serveCtx, terminal, watch, request.Notices)
	if config.IsUDPReverseMode(cfg) && cfg.Protocol == "udp" {
		strategy := dp.NewStrategy(
			strings.ToLower(cfg.DataPlane), cfg.ServerURL, tun.ID, authToken,
			cfg.UDPDst, cfg.UDPListen, runtime, enc, cfg.BackoffInitial, cfg.BackoffMax,
		)
		return handleUDPReverseMode(serveCtx, terminal, strategy, cleanup)
	}
	errCh := serveIncomingTunnel(serveCtx, terminal, cfg, incomingTunnel(cfg, tun, authToken))
	return waitForDataPlaneServe(serveCtx, terminal, errCh, cleanup)
}

// incomingTunnel describes the created tunnel for the expose-local serve loops,
// including the configured --backoff-initial/--backoff-max.
func incomingTunnel(cfg *config.Config, tun *ctrl.TunnelResponse, dpAuthToken string) *dp.IncomingTunnel {
	return &dp.IncomingTunnel{
		ServerURL: cfg.ServerURL, TunnelID: tun.ID, AuthToken: dpAuthToken, Backoff: cfg.ReconnectBackoff(),
		Target: cfg.TargetAddr, AllowedPorts: cfg.AllowedPorts, Encryption: cfg.EncryptionSettings(),
	}
}

type tunnelWatch struct {
	cfg         *config.Config
	id          string
	client      *http.Client
	bearer      string
	reservedURL string
	ownerID     int64
}

func watchTunnel(ctx context.Context, terminal *ctrl.TerminalCoordinator, watch *tunnelWatch, notices *ctrl.ClientNotices) {
	cfg := watch.cfg
	runtime := cfg.RuntimeSettings()
	if watch.client != nil && watch.client.Jar != nil && watch.bearer == "" {
		go auth.RunSessionRenewal(ctx, watch.client, cfg.ServerURL)
	}
	poll := ctrl.LifecyclePoll{
		Client: watch.client, ServerURL: cfg.ServerURL, ID: watch.id, Bearer: watch.bearer,
		Notices: notices, ReservedURL: watch.reservedURL, OwnerID: watch.ownerID,
	}
	go poll.Run(ctx, terminal.Signal, runtime.WatchInterval)
	if cfg.WatchWS {
		go poll.Watch(ctx, runtime, terminal.Signal)
	}
}

func serveIncomingTunnel(ctx context.Context, terminal *ctrl.TerminalCoordinator, cfg *config.Config, incoming *dp.IncomingTunnel) <-chan error {
	errCh := make(chan error, 1)
	runtime := cfg.RuntimeSettings()
	onLifecycle := tunnelLifecycleSignal(terminal, cfg.ServerURL)
	switch cfg.Protocol {
	case "udp":
		go func() { errCh <- dp.StartDataPlaneServeIncomingUDPContext(ctx, incoming, runtime, nil, onLifecycle) }()
		log.Printf("INFO: UDP expose-local mode active; backend target %s", cfg.TargetAddr)
	default:
		reporter := dp.NewBackendStateReporter(cfg.Protocol)
		go func() { errCh <- dp.StartDataPlaneServeIncomingContext(ctx, incoming, runtime, reporter, onLifecycle) }()
	}
	fmt.Printf("%sIf the local %s backend is unavailable, the tunnel remains active; later incoming traffic retries it.\n", clierrors.TerminalEmoji("💡 "), strings.ToUpper(cfg.Protocol))
	fmt.Printf("\n%sServing %s over data-plane. Press Ctrl+C to stop.\n", clierrors.TerminalEmoji("🔌 "), strings.ToUpper(cfg.Protocol))
	return errCh
}

// createdTunnelCleanup selects the local exit policy once from the create response.
func createdTunnelCleanup(guest bool, deleteTunnel func()) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if guest {
				fmt.Println("Guest tunnel remains active until it expires.")
				return
			}
			deleteTunnel()
		})
	}
}

func handleUDPReverseMode(ctx context.Context, terminal *ctrl.TerminalCoordinator, strategy dp.Strategy, cleanup func()) error {
	errCh := make(chan error, 1)
	fmt.Print(strategy.Description)
	fmt.Println("\n" + clierrors.TerminalEmoji("🔌 ") + "Press Ctrl+C to stop.")
	go func() { errCh <- runUDPStrategyContext(ctx, strategy) }()
	return waitForProtocol(ctx, terminal, errCh, serveExit{
		onError: func(err error) error {
			if err != nil {
				cleanup()
			}
			return err
		},
		onInterrupt: cleanup,
	})
}

func waitForDataPlaneServe(ctx context.Context, terminal *ctrl.TerminalCoordinator, errCh <-chan error, cleanup func()) error {
	return waitForProtocol(ctx, terminal, errCh, serveExit{
		onError: func(err error) error {
			if err == nil {
				return nil
			}
			cleanup()
			return fmt.Errorf("%sData-plane serve stopped: %w", clierrors.TerminalEmoji("❌ "), err)
		},
		onInterrupt: cleanup,
	})
}

// serveExit are the ways a serve loop ends besides a terminal lifecycle event.
type serveExit struct {
	onError     func(error) error // maps a serve-loop failure to the CLI result
	onInterrupt func()            // runs when the user interrupts, e.g. to delete the tunnel
}

// waitForProtocol blocks until the serve loop fails, the server ends the
// tunnel, or ctx is canceled by a user interrupt. A user interrupt runs
// exit.onInterrupt so a tunnel the CLI created is not left behind on the
// server; a server-initiated end does not, since the tunnel is already gone.
func waitForProtocol(ctx context.Context, terminal *ctrl.TerminalCoordinator, errCh <-chan error, exit serveExit) error {
	select {
	case <-ctx.Done():
		return finishInterrupted(terminal, exit)
	case <-terminal.Done():
		return terminal.ExitError()
	case err := <-errCh:
		if protocolv1.IsClientRefusal(err) {
			terminal.Signal(err)
		}
		if terminal.Err() != nil {
			return terminal.ExitError()
		}
		if ctx.Err() != nil {
			// The serve loop stopped because the user interrupted it.
			return finishInterrupted(terminal, exit)
		}
		if exit.onError != nil {
			return exit.onError(err)
		}
		return err
	}
}

func finishInterrupted(terminal *ctrl.TerminalCoordinator, exit serveExit) error {
	if terminal.Err() != nil {
		return terminal.ExitError()
	}
	if exit.onInterrupt != nil {
		exit.onInterrupt()
	}
	return nil
}

func tunnelLifecycleSignal(terminal *ctrl.TerminalCoordinator, server string) func(protocolv1.LifecycleEventPayload) {
	fallback := lifecycleSignal(terminal)
	if !protocolv1.TrustClientSupport(server) {
		return fallback
	}
	return func(payload protocolv1.LifecycleEventPayload) {
		if refusal := protocolv1.ClientRefusal(payload.Reason); refusal != nil && payload.TunnelID != "" {
			terminal.Signal(refusal)
			return
		}
		fallback(payload)
	}
}

func lifecycleSignal(terminal *ctrl.TerminalCoordinator) func(protocolv1.LifecycleEventPayload) {
	return func(payload protocolv1.LifecycleEventPayload) {
		terminal.Signal(ctrl.LifecycleError(&payload))
	}
}

func isHTTPProtocol(value string) bool {
	return value == protoHTTP || value == protoHTTPS
}

func ensureHTTPHasTarget(cfg *config.Config) error {
	if isHTTPProtocol(cfg.Protocol) && cfg.TargetAddr == "" {
		return fmt.Errorf("target address is required (e.g. 127.0.0.1:8000)")
	}
	return nil
}

func ensureTCPHasTarget(cfg *config.Config) error {
	if !strings.EqualFold(cfg.Protocol, "tcp") {
		return nil
	}
	if cfg.TargetAddr == "" {
		return fmt.Errorf("target address is required for TCP expose-local mode (e.g. 127.0.0.1:5433)")
	}
	return nil
}

func ensureUDPHasTarget(cfg *config.Config) error {
	if !config.IsUDPExposeLocalMode(cfg) {
		return nil
	}
	if cfg.TargetAddr == "" {
		return fmt.Errorf("target address is required for UDP expose-local mode (e.g. 127.0.0.1:9000)")
	}
	return nil
}

// --- UDP strategy helpers ----------------------------------------------------

func runUDPStrategyContext(ctx context.Context, strategy dp.Strategy) error {
	fmt.Println(strategy.RunningMessage)
	if err := strategy.RunContext(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s: %w", strategy.ErrLabel, err)
	}
	return nil
}
