package v1

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	StatusActive    = "active"
	StatusPaused    = "paused"
	StatusNotActive = "not active"
	StatusExpired   = "expired"
)

const (
	EventTunnelUpdated = "tunnel_updated"
	EventTunnelClosed  = "tunnel_closed"
)

const (
	ReasonDeleted            = "deleted"
	ReasonDeletedAll         = "deleted_all"
	ReasonClosedByClient     = "closed_by_client"
	ReasonClientDisconnected = "client_disconnected"
	ReasonExpired            = "expired"
	ReasonMonthlyTraffic     = "monthly_traffic"
	ReasonUnknown            = "unknown"
)

type LimitIndicatorState string

const (
	LimitIndicatorStateLimited     LimitIndicatorState = "limited"
	LimitIndicatorStateUnlimited   LimitIndicatorState = "unlimited"
	LimitIndicatorStateUnavailable LimitIndicatorState = "unavailable"
	LimitIndicatorStateZeroLimit   LimitIndicatorState = "zero_limit"
	LimitIndicatorStateExhausted   LimitIndicatorState = "exhausted"
	LimitIndicatorStateExpired     LimitIndicatorState = "expired"
)

type LimitIndicators struct {
	AsOf           time.Time                   `json:"as_of"`
	Lifetime       LifetimeLimitIndicator      `json:"lifetime"`
	Traffic        TrafficLimitIndicator       `json:"traffic"`
	MonthlyTraffic MonthlyEgressLimitIndicator `json:"monthly_traffic"`
	// MonthlyEgress is the deprecated wire alias retained for older clients.
	MonthlyEgress MonthlyEgressLimitIndicator `json:"monthly_egress"`
	HTTPRPM       HTTPRPMLimitIndicator       `json:"http_rpm"`
}

type LifetimeLimitIndicator struct {
	State            LimitIndicatorState `json:"state"`
	UsedSeconds      *int64              `json:"used_seconds"`
	RemainingSeconds *int64              `json:"remaining_seconds"`
	TotalSeconds     *int64              `json:"total_seconds"`
	ResetAt          *time.Time          `json:"reset_at"`
}

type TrafficLimitIndicator struct {
	State          LimitIndicatorState `json:"state"`
	UsedBytes      *int64              `json:"used_bytes"`
	RemainingBytes *int64              `json:"remaining_bytes"`
	TotalBytes     *int64              `json:"total_bytes"`
}

type MonthlyEgressLimitIndicator struct {
	State          LimitIndicatorState `json:"state"`
	UsedBytes      *int64              `json:"used_bytes"`
	RemainingBytes *int64              `json:"remaining_bytes"`
	TotalBytes     *int64              `json:"total_bytes"`
	ResetAt        *time.Time          `json:"reset_at"`
}

type HTTPRPMLimitIndicator struct {
	State             LimitIndicatorState `json:"state"`
	UsedRequests      *int64              `json:"used_requests"`
	RemainingRequests *int64              `json:"remaining_requests"`
	TotalRequests     *int64              `json:"total_requests"`
	ResetAt           *time.Time          `json:"reset_at"`
}

const (
	MessageTypeCreateTunnel  = "create_tunnel"
	MessageTypeTunnelCreated = "tunnel_created"
	MessageTypePing          = "ping"
	MessageTypePong          = "pong"
	MessageTypeCloseTunnel   = "close_tunnel"
	MessageTypeSubscribe     = "subscribe"
	MessageTypeSubscribed    = "subscribed"
	MessageTypeError         = "error"
)

type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func NewEnvelope(msgType string, payload any) Envelope {
	if payload == nil {
		return Envelope{Type: msgType}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("protocol/v1: marshal payload for %s: %v", msgType, err))
	}
	return Envelope{Type: msgType, Payload: b}
}

func (e Envelope) DecodePayload(target any) error {
	if len(e.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(e.Payload, target)
}

type Tunnel struct {
	ID                    string    `json:"id"`
	UserID                int64     `json:"user_id,omitempty"`
	OwnerLogin            string    `json:"owner_login,omitempty"`
	CreatorIP             string    `json:"creator_ip,omitempty"`
	Protocol              string    `json:"protocol"`
	Kind                  string    `json:"kind,omitempty"`
	TargetAddr            string    `json:"target_addr"`
	PublicURL             string    `json:"public_url"`
	Status                string    `json:"status"`
	CreatedAt             time.Time `json:"created_at"`
	LastActive            time.Time `json:"last_active"`
	Connections           int       `json:"connections"`
	RedirectHTTP          bool      `json:"redirect_http"`
	Transport             string    `json:"transport,omitempty"`
	TLSInsecureSkipVerify bool      `json:"tls_insecure_skip_verify,omitempty"`
	TLSServerName         string    `json:"tls_server_name,omitempty"`
	// DisableSPAShim skips path-ingress JS shim when true (tunnel-aware HTTP apps on path URLs).
	DisableSPAShim    bool             `json:"disable_spa_shim,omitempty"`
	Reachable         bool             `json:"reachable"`
	ReachCheckAt      time.Time        `json:"reach_check_at"`
	BytesUsed         int64            `json:"bytes_used"`
	ExpiresAt         time.Time        `json:"expires_at"`
	TrafficLimitBytes int64            `json:"traffic_limit_bytes"`
	IsGuest           bool             `json:"is_guest,omitempty"`
	IsPublic          bool             `json:"is_public"`
	LimitIndicators   *LimitIndicators `json:"limit_indicators,omitempty"`
}

type TunnelCreateRequest struct {
	Protocol              string `json:"protocol"`
	TargetAddr            string `json:"target_addr"`
	UserID                string `json:"user_id"`
	RedirectHTTP          *bool  `json:"redirect_http,omitempty"`
	TLSInsecureSkipVerify *bool  `json:"tls_insecure_skip_verify,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	DisableSPAShim        *bool  `json:"disable_spa_shim,omitempty"`
	IsPublic              *bool  `json:"is_public,omitempty"`
	// URL asks for a reserved public address: label.<domain> or an http(s)
	// URL for HTTP, tcp://host:port or udp://host:port for TCP and UDP.
	URL string `json:"url,omitempty"`
}

const (
	AttachmentHeader        = "X-Fortunnels-Attachment"
	EventTunnelAttachReady  = "tunnel_attach_ready"
	EventTunnelAttachFailed = "tunnel_attach_failed"
)

type AttachmentCode string

const (
	AttachmentTunnelInUse         AttachmentCode = "tunnel_in_use"
	AttachmentAddressUnavailable  AttachmentCode = "address_unavailable"
	AttachmentTunnelNotAttachable AttachmentCode = "tunnel_not_attachable"
)

type TunnelAttachmentResponse struct {
	ClientSupport    json.RawMessage `json:"client_support,omitempty"`
	Tunnel           Tunnel          `json:"tunnel"`
	DPAuth           string          `json:"dp_auth"`
	AttachmentTicket string          `json:"attachment_ticket"`
}

type TunnelAttachmentEvent struct {
	Event    string         `json:"event"`
	TunnelID string         `json:"tunnel_id"`
	Code     AttachmentCode `json:"code,omitempty"`
}

type TunnelPatchRequest struct {
	ID                    string `json:"id"`
	Action                string `json:"action"`
	RedirectHTTP          *bool  `json:"redirect_http,omitempty"`
	Transport             string `json:"transport,omitempty"`
	DisableSPAShim        *bool  `json:"disable_spa_shim,omitempty"`
	TLSInsecureSkipVerify *bool  `json:"tls_insecure_skip_verify,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	IsPublic              *bool  `json:"is_public,omitempty"`
}

// TunnelListResponse is returned for tunnel list and existence checks.
// Count is the number of tunnels in this JSON payload (current page size).
// Total is the total row count for the list scope (admin global, user-owned, or guest); set for all paginated GET /api/tunnels lists.
type TunnelListResponse struct {
	ClientSupport json.RawMessage `json:"client_support,omitempty"`
	// Outcome is present only for a single tunnel lookup.
	Outcome *LifecycleOutcome `json:"outcome,omitempty"`
	// Exists must serialize when false (no omitempty) so GET /api/tunnels?id=... can signal not found.
	Exists  bool     `json:"exists"`
	Status  string   `json:"status,omitempty"`
	Tunnels []Tunnel `json:"tunnels"`
	Count   int      `json:"count"`
	Total   int64    `json:"total"`
}

type DomainBindingRequest struct {
	TunnelID string `json:"tunnel_id"`
	Host     string `json:"host"`
}

type DomainBindingResponse struct {
	Status string `json:"status"`
}

type DomainListResponse struct {
	Domains map[string]string `json:"domains"`
	Count   int               `json:"count"`
}

type CreateTunnelPayload = TunnelCreateRequest

type CloseTunnelPayload struct {
	TunnelID string `json:"tunnel_id"`
}

type SubscribePayload struct {
	TunnelID string `json:"tunnel_id"`
}

type TunnelCreatedPayload struct {
	Tunnel Tunnel `json:"tunnel"`
}

type PongPayload struct {
	Timestamp int64 `json:"timestamp,omitempty"`
}

type ErrorPayload struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// APIError is the bounded JSON error contract used by control-plane endpoints.
type APIError struct {
	Guidance string `json:"guidance,omitempty"`
	Error    string `json:"error,omitempty"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
	Quota    string `json:"quota,omitempty"`
}

const (
	ActionContinue  = "continue"
	ActionStopOK    = "stop_ok"
	ActionStopError = "stop_error"
)

// LifecycleOutcome tells a serving client whether to keep running or exit.
// Message is optional plain text for the operator.
type LifecycleOutcome struct {
	Action  string `json:"action"`
	Message string `json:"message,omitempty"`
}

type LifecycleEventPayload struct {
	Outcome   *LifecycleOutcome `json:"outcome,omitempty"`
	TunnelID  string            `json:"tunnel_id"`
	Status    string            `json:"status,omitempty"`
	PublicURL string            `json:"public_url,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	ResetAt   *time.Time        `json:"reset_at,omitempty"`
}

func BuildTunnelUpdatedPayload(tunnelID, status, publicURL string) LifecycleEventPayload {
	payload := LifecycleEventPayload{TunnelID: tunnelID, Status: status}
	if publicURL != "" {
		payload.PublicURL = publicURL
	}
	return payload
}

func BuildTunnelClosedPayload(tunnelID, reason string) LifecycleEventPayload {
	if reason == "" {
		reason = ReasonUnknown
	}
	return LifecycleEventPayload{TunnelID: tunnelID, Reason: reason}
}

func IsTerminalStatus(status string) bool {
	return status == StatusExpired
}

func IsTerminalReason(reason string) bool {
	switch reason {
	case ReasonDeleted, ReasonDeletedAll, ReasonClosedByClient, ReasonClientDisconnected, ReasonExpired, ReasonMonthlyTraffic:
		return true
	default:
		return false
	}
}
