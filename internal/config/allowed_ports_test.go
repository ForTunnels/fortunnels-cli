// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAllowedPorts(t *testing.T) {
	tests := []struct {
		name, in string
		want     []int
	}{
		{name: "empty", in: "", want: nil},
		{name: "one port", in: "3001", want: []int{3001}},
		{name: "list with spaces and duplicates", in: " 3001, 3002,3001 ", want: []int{3001, 3002}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAllowedPorts(tt.in)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseAllowedPorts_RejectsInvalidPorts(t *testing.T) {
	for _, in := range []string{"0", "65536", "-1", "+80", "080", "80,", "http", "3001;3002"} {
		t.Run(in, func(t *testing.T) {
			_, err := ParseAllowedPorts(in)

			require.ErrorIs(t, err, errAllowPorts)
		})
	}
}
