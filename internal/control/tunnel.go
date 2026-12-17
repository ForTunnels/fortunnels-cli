// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fortunnels/client/internal/support"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

type TunnelResponse = protocolv1.Tunnel

// CreatedTunnel is the response to creating a tunnel: the tunnel plus the
// data-plane credential the server issues only in that response, never on list
// or detail requests.
type CreatedTunnel struct {
	TunnelResponse
	DPAuth   string `json:"dp_auth,omitempty"`
	Guidance string `json:"-"`
}

const maxTunnelErrorBodyBytes = 64 << 10

// maxTunnelResponseBytes bounds a successful tunnel API response body; a
// legitimate one is a few kilobytes.
const maxTunnelResponseBytes = 1 << 20

// TunnelCreateError preserves the safe structured server error contract while
// keeping legacy status/body responses compatible.
type TunnelCreateError struct {
	Status   int
	Code     string
	Message  string
	Quota    string
	Guidance string
}

func (e *TunnelCreateError) Error() string {
	if e == nil {
		return "tunnel creation failed"
	}
	if e.Guidance != "" {
		return fmt.Sprintf("server returned status %d: %s", e.Status, e.Guidance)
	}
	if e.Message != "" {
		return fmt.Sprintf("server returned status %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("server returned status %d", e.Status)
}

// ServerGuidance supplies optional safe text for credential rejection and hint selection.
func (e *TunnelCreateError) ServerGuidance() string { return e.Guidance }

func (e *TunnelCreateError) ErrorCode() string { return e.Code }
func (e *TunnelCreateError) HTTPStatus() int   { return e.Status }

// createTunnelWithClient allows passing http.Client (with cookiejar), bearer token, and optional CSRF header for session auth.
func CreateTunnelWithClient(
	serverURL, localAddr, protocol, userID string,
	client *http.Client,
	bearer, csrf string,
) (*CreatedTunnel, error) {
	return createTunnelRequest(context.Background(), &CreateRequest{
		ServerURL: serverURL, LocalAddr: localAddr, Protocol: protocol, UserID: userID,
		Client: client, Bearer: bearer, CSRF: csrf,
	})
}

func tunnelCreationBody(localAddr, protocol, userID string) *protocolv1.TunnelCreateRequest {
	requestBody := protocolv1.TunnelCreateRequest{
		TargetAddr: localAddr,
		Protocol:   protocol,
		UserID:     userID,
	}
	if strings.EqualFold(protocol, "https") {
		// Auto-configure localhost HTTPS targets for local dev (self-signed cert, SNI).
		if h, _, err := net.SplitHostPort(localAddr); err == nil {
			if isLoopbackTargetHost(h) {
				insecure := true
				requestBody.TLSInsecureSkipVerify = &insecure
				requestBody.TLSServerName = "localhost"
			}
		}
	}

	return &requestBody
}

func newTunnelCreateRequest(ctx context.Context, input *CreateRequest) (*http.Request, error) {
	body := tunnelCreationBody(input.LocalAddr, input.Protocol, input.UserID)
	body.URL = input.URL
	jsonData, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, input.ServerURL+"/api/tunnels", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Without Accept the server answers plan denials with an HTML page instead of the JSON error code.
	req.Header.Set("Accept", "application/json")
	if protocolv1.ValidClientVersion(input.ClientVersion) {
		req.Header.Set(protocolv1.ClientVersionHeader, input.ClientVersion)
	}
	return req, nil
}

func createTunnelRequest(ctx context.Context, input *CreateRequest) (*CreatedTunnel, error) {
	ctx, cancel := context.WithTimeout(ctx, createAttemptTimeout)
	defer cancel()
	req, err := newTunnelCreateRequest(ctx, input)
	if err != nil {
		return nil, err
	}
	auth := requestAuth{client: input.Client, bearer: input.Bearer, csrf: input.CSRF}
	resp, err := auth.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		// Bound hostile or accidental server bodies before parsing or displaying.
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxTunnelErrorBodyBytes+1)) //nolint:errcheck // best-effort body
		if resp.StatusCode == http.StatusForbidden && len(bodyBytes) <= maxTunnelErrorBodyBytes && protocolv1.TrustClientSupport(input.ServerURL) {
			if refusal := protocolv1.DecodeClientRefusal(bodyBytes); refusal != nil {
				return nil, refusal
			}
		}
		if len(bodyBytes) > maxTunnelErrorBodyBytes {
			bodyBytes = bodyBytes[:maxTunnelErrorBodyBytes]
		}
		return nil, decodeTunnelCreateError(resp.StatusCode, bodyBytes)
	}

	var result struct {
		CreatedTunnel
		ClientSupport json.RawMessage `json:"client_support,omitempty"`
		RawGuidance   json.RawMessage `json:"guidance"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTunnelResponseBytes)).Decode(&result); err != nil {
		return nil, err
	}

	input.Notices.observe(result.ClientSupport)
	result.Guidance = support.ServerText(result.RawGuidance)
	return &result.CreatedTunnel, nil
}

func decodeTunnelCreateError(status int, body []byte) error {
	var apiErr struct {
		protocolv1.APIError
		RawGuidance json.RawMessage `json:"guidance"`
	}
	if json.Unmarshal(body, &apiErr) == nil {
		message := apiErr.Message
		if message == "" {
			message = apiErr.Error
		}
		return &TunnelCreateError{
			Status:   status,
			Code:     support.SanitizeTerminalText(apiErr.Code),
			Message:  truncateErrorBody(support.SanitizeTerminalText(message)),
			Quota:    support.SanitizeTerminalText(apiErr.Quota),
			Guidance: support.ServerText(apiErr.RawGuidance),
		}
	}
	return &TunnelCreateError{Status: status, Message: truncateErrorBody(support.SanitizeTerminalText(strings.TrimSpace(string(body))))}
}

const maxTunnelErrorBodyRunes = 200

func truncateErrorBody(body string) string {
	if body == "" {
		return ""
	}
	if utf8.RuneCountInString(body) <= maxTunnelErrorBodyRunes {
		return body
	}
	runes := []rune(body)
	return string(runes[:maxTunnelErrorBodyRunes]) + "..."
}

// rewriteIngressPublicURL replaces loopback hosts in tcp:// and udp:// URLs with the API server's
// hostname so the CLI shows an address remote users can reach (backward-compatible with older servers).
func rewriteIngressPublicURL(serverURL, publicURL string) string {
	if strings.TrimSpace(serverURL) == "" {
		return publicURL
	}
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" {
		return publicURL
	}
	if u.Scheme != "tcp" && u.Scheme != "udp" {
		return publicURL
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return publicURL
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "0.0.0.0", "::1", "[::1]", "::", "[::]":
	default:
		return publicURL
	}
	base, err := url.Parse(serverURL)
	if err != nil {
		return publicURL
	}
	displayHost := base.Hostname()
	if displayHost == "" {
		return publicURL
	}
	if strings.Contains(displayHost, ":") {
		return fmt.Sprintf("%s://[%s]:%s", u.Scheme, displayHost, port)
	}
	return fmt.Sprintf("%s://%s:%s", u.Scheme, displayHost, port)
}

// DeleteTunnelWithClient sends DELETE /api/tunnels?id=<id> using the given client.
// It cleans up an owned tunnel on local exit or startup failure and logs the result.
// It keeps ctx values but not its cancellation, since cleanup usually runs after
// the serve context is canceled.
func DeleteTunnelWithClient(ctx context.Context, serverURL, tunnelID string, client *http.Client, bearer, csrf string) {
	auth := requestAuth{client: client, bearer: bearer, csrf: csrf}
	auth.deleteTunnel(ctx, serverURL, tunnelID, log.Default())
}

func (a requestAuth) deleteTunnel(ctx context.Context, serverURL, tunnelID string, out Output) {
	if tunnelID == "" {
		return
	}
	displayID := support.SanitizeTerminalText(tunnelID)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	params := url.Values{}
	params.Set("id", tunnelID)
	req, err := http.NewRequestWithContext(ctx, "DELETE", serverURL+"/api/tunnels?"+params.Encode(), http.NoBody)
	if err != nil {
		out.Printf("[ERROR] cleanup failed tunnelID=%s: %s", displayID, support.SanitizeTerminalText(err.Error()))
		return
	}
	resp, err := a.do(req)
	if err != nil {
		out.Printf("[ERROR] cleanup failed tunnelID=%s: %s", displayID, support.SanitizeTerminalText(err.Error()))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		out.Printf("[INFO] cleanup succeeded tunnelID=%s", displayID)
	} else {
		out.Printf("[ERROR] cleanup failed tunnelID=%s status=%d", displayID, resp.StatusCode)
	}
}

// printTunnelInfo displays comprehensive information about the created tunnel.
// serverURL is the API base URL (e.g. https://fortunnels.ru); used to fix tcp/udp loopback public URLs in the CLI.
func PrintTunnelInfo(serverURL string, tunnel *TunnelResponse) {
	PrintTunnelInfoWithOutput(StdOutput{}, serverURL, tunnel)
}

func PrintTunnelInfoWithOutput(out Output, serverURL string, tunnel *TunnelResponse) {
	PrintCreatedTunnel(out, serverURL, &CreatedTunnel{TunnelResponse: *tunnel})
}

// PrintCreatedTunnel prefers a server guest notice to locally composed advice.
func PrintCreatedTunnel(out Output, serverURL string, created *CreatedTunnel) {
	tunnel := &created.TunnelResponse
	if out == nil {
		out = StdOutput{}
	}
	out.Printf("%sTunnel created successfully!\n", support.TerminalEmoji("✅ "))
	out.Printf("%sPublic URL: %s\n", support.TerminalEmoji("🔗 "), support.SanitizeTerminalText(rewriteIngressPublicURL(serverURL, tunnel.PublicURL)))
	out.Printf("%sTunnel ID: %s\n", support.TerminalEmoji("🆔 "), support.SanitizeTerminalText(tunnel.ID))
	out.Printf("%sStatus: %s\n", support.TerminalEmoji("📊 "), support.SanitizeTerminalText(tunnel.Status))
	if tunnel.IsGuest {
		if created.Guidance != "" {
			out.Printf("%s%s\n", support.TerminalEmoji("ℹ️ "), created.Guidance)
			return
		}
		out.Printf(
			"%sГостевой туннель: срок жизни до %s%s.\n", support.TerminalEmoji("ℹ️ "),
			tunnel.ExpiresAt.Local().Format("2006-01-02 15:04:05"),
			guestTrafficLimitSuffix(tunnel.TrafficLimitBytes),
		)
		if signupURL := guestSignupHint(serverURL); signupURL != "" {
			out.Printf("%sБесплатный аккаунт: дашборд, инспектор запросов, TCP/UDP-туннели и CLI-токен — %s\n", support.TerminalEmoji("💡 "), signupURL)
		}
	}
}

// guestSignupHint builds the registration URL from the tunnel server's origin.
// It returns an empty string when the server URL lacks a usable HTTP(S) origin.
func guestSignupHint(serverURL string) string {
	server, err := url.Parse(serverURL)
	if err != nil || server.Host == "" || (server.Scheme != "http" && server.Scheme != "https") {
		return ""
	}
	signup := url.URL{Scheme: server.Scheme, Host: server.Host, Path: "/", RawQuery: "register=1"}
	return signup.String()
}

// isLoopbackTargetHost reports whether host is localhost or a loopback address.
func isLoopbackTargetHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// guestTrafficLimitSuffix renders the server-reported traffic cap; an unknown
// cap is omitted rather than guessed.
func guestTrafficLimitSuffix(limitBytes int64) string {
	if limitBytes <= 0 {
		return ""
	}
	return ", лимит трафика " + formatByteSize(limitBytes)
}

func formatByteSize(n int64) string {
	const kb, mb, gb = 1 << 10, 1 << 20, 1 << 30
	value, unit := float64(n), "B"
	switch {
	case n >= gb:
		value, unit = float64(n)/gb, "GB"
	case n >= mb:
		value, unit = float64(n)/mb, "MB"
	case n >= kb:
		value, unit = float64(n)/kb, "KB"
	}
	return strconv.FormatFloat(math.Round(value*10)/10, 'f', -1, 64) + " " + unit
}

// WarnGuestTunnelWithLogin prints a stderr hint when login was provided but the tunnel is guest.
func WarnGuestTunnelWithLogin(loginUsed bool, tunnel *TunnelResponse) {
	if !loginUsed || tunnel == nil || !tunnel.IsGuest {
		return
	}
	fmt.Fprintf(os.Stderr, "%sTunnel created as guest; login credentials were not applied. Check fortunnels.yml authtoken or server auth.\n", support.TerminalEmoji("⚠️  "))
}
