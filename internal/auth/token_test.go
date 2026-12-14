// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestComputeDataPlaneAuthWithPSK_Fallback(t *testing.T) {
	tid := "t-1"
	got := ComputeDataPlaneAuthWithPSK(tid, "", "", "psk-fallback-psk-fallback-psk", true)
	want := computeHMAC("psk-fallback-psk-fallback-psk", tid)
	assert.Equal(t, want, got)
	assert.Empty(t, ComputeDataPlaneAuthWithPSK(tid, "", "", "", true))
}

func TestComputeHMAC(t *testing.T) {
	// RFC 4231, test case 2 (HMAC-SHA-256).
	const want = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	assert.Equal(t, want, computeHMAC("Jefe", "what do ya want for nothing?"))
}
