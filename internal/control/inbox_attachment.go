// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/fortunnels/client/internal/serverorigin"
	"github.com/fortunnels/client/internal/targetaddr"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

// InboxAttachmentClient requests one-use grants with the owner's account.
type InboxAttachmentClient struct {
	ClientVersion string
	Notices       *ClientNotices
	serverURL     string
	auth          requestAuth
}

// NewInboxAttachmentClient binds the account to the configured server and
// prevents request redirects from carrying its credentials elsewhere.
func NewInboxAttachmentClient(serverURL string, client *http.Client, bearer, csrf string) *InboxAttachmentClient {
	var direct http.Client
	if client != nil {
		direct = *client
	}
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &InboxAttachmentClient{serverURL: serverURL, auth: requestAuth{client: &direct, bearer: bearer, csrf: csrf}}
}

// InboxAttachment contains server-validated tunnel metadata and headers for one upgrade.
type InboxAttachment struct {
	Tunnel  TunnelResponse
	Headers http.Header
	advice  json.RawMessage
}

var (
	errAttachOwner     = errors.New("inbox attachment requires owner authentication")
	errAttachServer    = errors.New("invalid inbox attachment server")
	errAttachResponse  = errors.New("invalid inbox attachment response")
	errAttachTransport = errors.New("inbox attachment request could not reach the server")
	errAttachRead      = errors.New("could not read inbox attachment response")
	errAttachRejected  = errors.New("inbox attachment rejected")
)

// Attach uses the fixed-origin owner endpoint without creating or mutating a tunnel.
func (c *InboxAttachmentClient) Attach(ctx context.Context, id string) (*InboxAttachment, error) {
	endpoint, err := c.origin()
	if err != nil {
		return nil, err
	}
	endpoint.Path = "/ws"
	wsHeaders := wsDialHeaders(c.auth.client, endpoint.String(), c.auth.bearer)
	if wsHeaders.Get("Authorization") == "" && wsHeaders.Get("Cookie") == "" {
		return nil, errAttachOwner
	}

	route := endpoint.String()
	endpoint.Path = "/api/tunnels/"
	req, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String()+url.PathEscape(id)+"/attach", http.NoBody)
	if requestErr != nil {
		return nil, errAttachServer
	}
	if protocolv1.ValidClientVersion(c.ClientVersion) {
		req.Header.Set(protocolv1.ClientVersionHeader, c.ClientVersion)
	}
	resp, err := c.auth.do(req)
	if err != nil {
		return nil, safeAttachTransportError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, c.attachmentResponseError(resp)
	}

	headers := wsDialHeaders(c.auth.client, route, c.auth.bearer)
	grant, err := decodeInboxAttachment(resp.Body, id, headers)
	if err == nil {
		c.Notices.observe(grant.advice)
	}
	return grant, err
}

func (c *InboxAttachmentClient) origin() (*url.URL, error) {
	if serverorigin.ValidateHTTPURL(c.serverURL) != nil {
		return nil, errAttachServer
	}
	server, err := url.Parse(c.serverURL)
	if err != nil || server.User != nil {
		return nil, errAttachServer
	}
	return &url.URL{Scheme: server.Scheme, Host: server.Host}, nil
}

func safeAttachTransportError(err error) error {
	var network *net.OpError
	if errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errAttachTransport
	}
	return errAttachServer
}

func decodeInboxAttachment(reader io.Reader, id string, headers http.Header) (*InboxAttachment, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxTunnelErrorBodyBytes+1))
	if err != nil {
		return nil, errAttachRead
	}
	var grant protocolv1.TunnelAttachmentResponse
	if len(body) > maxTunnelErrorBodyBytes || json.Unmarshal(body, &grant) != nil || !validInboxGrant(id, &grant) {
		return nil, errAttachResponse
	}
	headers.Set(protocolv1.AttachmentHeader, grant.AttachmentTicket)
	headers.Set("X-Fortunnels-DP-Auth", grant.DPAuth)
	return &InboxAttachment{Tunnel: grant.Tunnel, Headers: headers, advice: grant.ClientSupport}, nil
}

func validInboxGrant(id string, grant *protocolv1.TunnelAttachmentResponse) bool {
	tun := &grant.Tunnel
	return tun.ID == id && tun.Kind == "webhook" && tun.UserID > 0 && !tun.IsGuest &&
		strings.TrimSpace(tun.PublicURL) != "" && validSavedInboxTarget(tun.Protocol, tun.TargetAddr) &&
		validGrantHeader(grant.DPAuth) && validGrantHeader(grant.AttachmentTicket)
}

func validSavedInboxTarget(protocol, target string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case schemeHTTP, schemeHTTPS:
		return targetaddr.Validate(target) == nil
	default:
		return false
	}
}

func validGrantHeader(value string) bool {
	return value != "" && !strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r >= 0x7f })
}

func (c *InboxAttachmentClient) attachmentResponseError(resp *http.Response) error {
	if resp.StatusCode == http.StatusForbidden && protocolv1.TrustClientSupport(c.serverURL) {
		if refusal := protocolv1.ReadClientRefusal(resp.Body); refusal != nil {
			return refusal
		}
	}

	if resp.StatusCode == http.StatusConflict {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxTunnelErrorBodyBytes+1))
		if err == nil && len(body) <= maxTunnelErrorBodyBytes {
			var result protocolv1.APIError
			if json.Unmarshal(body, &result) == nil {
				switch protocolv1.AttachmentCode(result.Code) {
				case protocolv1.AttachmentTunnelInUse, protocolv1.AttachmentAddressUnavailable, protocolv1.AttachmentTunnelNotAttachable:
					return &TunnelCreateError{Status: resp.StatusCode, Code: result.Code, Message: result.Code}
				}
			}
		}
	}
	return fmt.Errorf("%w (HTTP %d)", errAttachRejected, resp.StatusCode)
}

// IsAttachmentRetryable identifies transient request failures and an occupied
// inbox. The caller owns its retry deadline and requests a fresh grant each time.
func IsAttachmentRetryable(err error) bool {
	var conflict *TunnelCreateError
	return errors.Is(err, errAttachTransport) || errors.Is(err, errAttachRead) ||
		(errors.As(err, &conflict) && conflict.Status == http.StatusConflict &&
			conflict.Code == string(protocolv1.AttachmentTunnelInUse))
}
