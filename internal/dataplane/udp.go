// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package dataplane

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"

	"github.com/fortunnels/client/internal/numconv"
	"github.com/fortunnels/client/internal/tunnelerr"
	protocolv1 "github.com/fortunnels/client/shared/protocol/v1"
)

var (
	errInvalidUDPFrame      = errors.New("invalid UDP frame")
	errUnexpectedUDPPreface = errors.New("expected udp preface")
)

// StartDataPlaneServeIncomingUDP accepts smux streams opened by server UDP ingress and bridges to a local UDP backend.
func StartDataPlaneServeIncomingUDPContext(
	ctx context.Context,
	tunnel *IncomingTunnel,
	runtime RuntimeSettings,
	reporter BackendStateReporter,
	onLifecycle func(protocolv1.LifecycleEventPayload),
) error {
	return startIncomingDataPlaneContext(ctx, tunnel, runtime, reporter, onLifecycle, serveIncomingUDPStream, "incoming udp stream error")
}

func serveIncomingUDPStream(stream io.ReadWriteCloser, policy *incomingPolicy) error {
	defer stream.Close()
	reporter := policy.reporter
	rd := bufio.NewReader(stream)
	pre, err := readPrefaceBounded(stream, rd, policy.prefaceWait())
	if err != nil {
		return err
	}
	if !strings.EqualFold(pre.proto, "udp") {
		return fmt.Errorf("%w, got %q", errUnexpectedUDPPreface, pre.proto)
	}
	if pre.dst == "" {
		return fmt.Errorf("stream preface missing or empty dst")
	}
	dst, err := resolveDestination(policy, pre.dst)
	if err != nil {
		return err
	}
	payloadStream, err := wrapClientStream(splitConn{Reader: rd, Writer: stream, Closer: stream}, policy.tunnelID, policy.enc, nil)
	if err != nil {
		return err
	}
	raddr, err := net.ResolveUDPAddr("udp", dst)
	if err != nil {
		return fmt.Errorf("resolve udp dst: %w", err)
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		if reporter != nil {
			reporter(dst, err)
		}
		return err
	}
	defer uc.Close()
	if reporter != nil {
		reporter(dst, nil)
	}
	return bridgeUDPStreamAndBackend(payloadStream, uc, dst, reporter)
}

func bridgeUDPStreamAndBackend(stream io.ReadWriteCloser, uc *net.UDPConn, dst string, reporter BackendStateReporter) error {
	errCh := make(chan error, 2)
	go func() {
		defer func() { _ = uc.Close() }()
		for {
			packet, readErr := readUDPPacket(stream)
			if readErr != nil {
				errCh <- readErr
				return
			}
			if _, writeErr := uc.Write(packet); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
	go func() {
		defer stream.Close()
		buf := make([]byte, udpMaxPacketSize)
		for {
			n, readErr := uc.Read(buf)
			if readErr != nil {
				if reporter != nil && !tunnelerr.IsBenignCopyError(readErr) {
					reporter(dst, readErr)
				}
				errCh <- readErr
				return
			}
			if n <= 0 {
				continue
			}
			if writeErr := writeUDPPacket(stream, buf[:n]); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
	first := <-errCh
	second := <-errCh
	if first != nil && !tunnelerr.IsBenignCopyError(first) {
		if second != nil && !tunnelerr.IsBenignCopyError(second) {
			log.Printf("bridgeUDPStreamAndBackend secondary error: %v", second)
		}
		return first
	}
	if second != nil && !tunnelerr.IsBenignCopyError(second) {
		return second
	}
	return nil
}

// UDPStartConfig describes one reverse UDP data-plane listener and target.
type UDPStartConfig struct {
	ServerURL   string
	TunnelID    string
	Dst         string
	ListenAddr  string
	Runtime     RuntimeSettings
	Encryption  EncryptionSettings
	DPAuthToken string
}

// StartDataPlaneUDP listens on udpListen and forwards via WS/smux to server.
func StartDataPlaneUDPContext(ctx context.Context, config *UDPStartConfig) error {
	if _, _, _, err := buildWebSocketURL(config.ServerURL, config.TunnelID, config.DPAuthToken); err != nil {
		return permanentError{err}
	}
	uc, err := listenReverseUDP(config.ListenAddr)
	if err != nil {
		return err
	}
	defer uc.Close()
	endpoint := dataPlaneEndpoint{serverURL: config.ServerURL, tunnelID: config.TunnelID, authToken: config.DPAuthToken}
	sess, features, cleanup, err := createDataPlaneSessionWithFeatures(endpoint, config.Runtime)
	if err != nil {
		return err
	}
	defer cleanup()
	stopCloser := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = uc.Close()
			cleanup()
		case <-stopCloser:
		}
	}()
	defer close(stopCloser)
	wrapped, err := setupReverseUDPStream(sess, reverseUDPPreface{
		dst: config.Dst, tunnelID: config.TunnelID, flowFraming: features.udpFlowV1,
	}, config.Encryption, features)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	defer wrapped.Close()
	return relayReverseUDP(ctx, wrapped, uc, features.udpFlowV1)
}

func listenReverseUDP(address string) (*net.UDPConn, error) {
	laddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, permanentError{fmt.Errorf("resolve udp listen: %w", err)}
	}
	uc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, permanentError{fmt.Errorf("listen udp: %w", err)}
	}
	return uc, nil
}

func relayReverseUDP(ctx context.Context, wrapped io.ReadWriteCloser, uc *net.UDPConn, flowFraming bool) error {
	// stop serving if tunnel was deleted on server (future enhancement via watchTunnelDeleted)
	errCh := make(chan error, 2)
	if flowFraming {
		startUDPFlowStreamRelays(wrapped, uc, errCh, newUDPFlowRegistry())
	} else {
		peer := &legacyUDPPeer{}
		startUDPLocalToStream(wrapped, uc, errCh, peer)
		startStreamToUDPLocal(wrapped, uc, errCh, peer)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func startUDPLocalToStream(wrapped io.Writer, uc *net.UDPConn, errCh chan<- error, peer *legacyUDPPeer) {
	startUDPLocalToPackets(func(payload []byte) error { return writeUDPPacket(wrapped, payload) }, 0, uc, errCh, peer)
}

type (
	packetWriter func([]byte) error
	packetReader func() ([]byte, error)
)

// startUDPLocalToPackets forwards datagrams from the pinned local peer;
// oversized datagrams and other senders are dropped.
func startUDPLocalToPackets(
	writePacket packetWriter,
	maxPayload int,
	uc *net.UDPConn,
	errCh chan<- error,
	peer *legacyUDPPeer,
) {
	go func() {
		buf := make([]byte, udpMaxPacketSize)
		var drops uint64
		for {
			n, src, err := uc.ReadFromUDP(buf)
			if err != nil {
				errCh <- err
				return
			}
			if n <= 0 {
				continue
			}
			if maxPayload > 0 && n > maxPayload {
				logDTLSRecordDrop(&drops, n)
				continue
			}
			if !peer.admit(src) {
				continue
			}
			if writeErr := writePacket(buf[:n]); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
}

func startStreamToUDPLocal(wrapped io.Reader, uc *net.UDPConn, errCh chan<- error, peer *legacyUDPPeer) {
	startPacketsToUDPLocal(func() ([]byte, error) { return readUDPPacket(wrapped) }, uc, errCh, peer)
}

// startPacketsToUDPLocal delivers server packets to the pinned local peer.
func startPacketsToUDPLocal(readPacket packetReader, uc udpReplyWriter, errCh chan<- error, peer *legacyUDPPeer) {
	go func() {
		var drops, writeDrops uint64
		for {
			packet, err := readPacket()
			if errors.Is(err, errInvalidDTLSRecord) || errors.Is(err, errDTLSRecordPayloadTooLarge) {
				logDTLSRecordDrop(&drops, len(packet))
				continue
			}
			if err != nil {
				errCh <- err
				return
			}
			dst := peer.current()
			if dst == nil {
				continue
			}
			if writeErr := writeLocalReply(uc, packet, dst, &writeDrops); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
}

// legacyUDPPeer is the one local UDP peer that legacy reverse UDP framing
// serves. Legacy frames carry no flow id, so a reply cannot say which local
// sender it is for. The first local source is pinned and datagrams from any
// other source are dropped; otherwise another local process could send one
// datagram and receive the next reply meant for the real client.
type legacyUDPPeer struct {
	mu      sync.Mutex
	addr    *net.UDPAddr
	dropped uint64
}

// admit pins src when no peer is pinned yet and reports whether src is the
// pinned peer.
func (p *legacyUDPPeer) admit(src *net.UDPAddr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.addr == nil {
		p.addr = src
		return true
	}
	if sameUDPAddr(p.addr, src) {
		return true
	}
	p.dropped++
	if p.dropped == 1 || p.dropped%100 == 0 {
		log.Printf("udp: dropped datagram from %s; the server uses legacy framing, which serves only the first local sender %s (dropped=%d)",
			src, p.addr, p.dropped)
	}
	return false
}

// current returns the pinned peer, or nil before the first datagram.
func (p *legacyUDPPeer) current() *net.UDPAddr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone
}

func writeUDPPacket(w io.Writer, payload []byte) error {
	length, err := numconv.ToUint16Size(len(payload))
	if err != nil {
		return err
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], length)
	if _, writeErr := w.Write(hdr[:]); writeErr != nil {
		return writeErr
	}
	_, writeErr := w.Write(payload)
	return writeErr
}

func readUDPPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n <= 0 || n > udpDatagramMaxSize {
		return nil, fmt.Errorf("%w: payload length %d", errInvalidUDPFrame, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
