// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package numconv

import "testing"

func TestToUint32Size(t *testing.T) {
	tests := []struct {
		name    string
		input   int
		wantErr bool
	}{
		{"valid small", 100, false},
		{"valid large", 1000000, false},
		{"zero", 0, false},
		{"negative", -1, true},
		{"max uint32", 4294967295, false},
		{"over max", 4294967296, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ToUint32Size(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ToUint32Size(%d) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && result != uint32(tt.input) {
				t.Errorf("ToUint32Size(%d) = %d, want %d", tt.input, result, tt.input)
			}
		})
	}
}

func TestToUint16Size(t *testing.T) {
	tests := []struct {
		name    string
		input   int
		wantErr bool
	}{
		{"valid small", 100, false},
		{"zero", 0, false},
		{"negative", -1, true},
		{"max uint16", 65535, false},
		{"over max", 65536, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ToUint16Size(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ToUint16Size(%d) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && result != uint16(tt.input) {
				t.Errorf("ToUint16Size(%d) = %d, want %d", tt.input, result, tt.input)
			}
		})
	}
}
