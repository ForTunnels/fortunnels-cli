// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/fortunnels/client/internal/serverorigin"
)

// csrfCookieName matches internal/security/csrf.go (double-submit cookie).
const csrfCookieName = "csrf_token"

// ClientOptions are the runtime authentication settings resolved by the CLI.
type ClientOptions struct {
	ServerURL             string
	Login                 string
	Password              string
	Token                 string
	TokenFlagProvided     bool
	TokenFromConfigFile   bool
	RuntimeServerSelected bool
}

// ClientSession is the HTTP client and credentials established for one CLI run.
type ClientSession struct {
	Client *http.Client
	Bearer string
	CSRF   string
}

// SetupAuthentication configures HTTP client and authentication for tunnel creation.
// CSRF is set after login/password when the server issues a csrf_token cookie
// (needed for session POST/DELETE when CSRF is enabled).
//
// Precedence: explicit --token flag, then --login + password, then config/env token, else guest.
func SetupAuthentication(opts ClientOptions) (ClientSession, error) {
	direct := directHTTPClient(opts.RuntimeServerSelected)
	if opts.TokenFlagProvided && strings.TrimSpace(opts.Token) != "" {
		return ClientSession{Client: direct, Bearer: strings.TrimSpace(opts.Token)}, nil
	}
	if strings.TrimSpace(opts.Login) != "" && strings.TrimSpace(opts.Password) != "" {
		return loginSession(opts, direct)
	}
	return tokenSession(opts, direct)
}

func directHTTPClient(restricted bool) *http.Client {
	if restricted {
		return &http.Client{CheckRedirect: serverorigin.CheckRedirect}
	}
	return nil
}

func loginSession(opts ClientOptions, direct *http.Client) (ClientSession, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return ClientSession{}, fmt.Errorf("create cookie jar: %w", err)
	}
	httpClient := &http.Client{Timeout: 10 * time.Second, Jar: jar}
	if direct != nil {
		httpClient.CheckRedirect = direct.CheckRedirect
	}
	if err := loginLocal(httpClient, opts.ServerURL, opts.Login, opts.Password); err != nil {
		return ClientSession{}, fmt.Errorf("login failed: %w", err)
	}
	if err := bootstrapCSRFCookie(httpClient, opts.ServerURL); err != nil {
		return ClientSession{}, err
	}
	csrf := csrfTokenFromJar(httpClient, opts.ServerURL)
	if csrf == "" {
		log.Printf("[WARN] csrf bootstrap: csrf_token cookie not set (server may have CSRF disabled)")
	}
	return ClientSession{Client: httpClient, CSRF: csrf}, nil
}

func tokenSession(opts ClientOptions, direct *http.Client) (ClientSession, error) {
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		return ClientSession{Client: direct}, nil
	}
	if err := validateConfigAuthtoken(token, opts.TokenFromConfigFile); err != nil {
		return ClientSession{}, err
	}
	return ClientSession{Client: direct, Bearer: token}, nil
}

// loginLocal performs POST /auth/login-local and stores cookie in provided http.Client jar
func loginLocal(client *http.Client, serverURL, login, password string) error {
	payload := map[string]string{"login": login, "password": password}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal login payload: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", serverURL+"/auth/login-local", bytes.NewBuffer(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if requestErr := serverorigin.RedactRedirectError(err, client.CheckRedirect != nil); requestErr != nil {
		return requestErr
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("login failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

// bootstrapCSRFCookie performs a safe GET so the server can set csrf_token (CSRF middleware on GET).
func bootstrapCSRFCookie(client *http.Client, serverURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := sessionInfoRequest(ctx, serverURL)
	if err != nil {
		return fmt.Errorf("csrf bootstrap: %w", err)
	}
	resp, err := client.Do(req)
	if requestErr := serverorigin.RedactRedirectError(err, client.CheckRedirect != nil); requestErr != nil {
		return fmt.Errorf("csrf bootstrap: %w", requestErr)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return fmt.Errorf("csrf bootstrap: drain body: %w", err)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return fmt.Errorf("csrf bootstrap: server returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sessionInfoRequest(ctx context.Context, serverURL string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+"/auth/me", http.NoBody)
}

func csrfTokenFromJar(client *http.Client, serverURL string) string {
	if client == nil || client.Jar == nil {
		return ""
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		return ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == csrfCookieName && c.Value != "" {
			return c.Value
		}
	}
	return ""
}
