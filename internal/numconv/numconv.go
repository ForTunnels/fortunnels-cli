// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

// Package numconv provides checked conversions from int to unsigned frame
// sizes.
package numconv

import (
	"errors"
	"fmt"
	"math"
)

var errValueExceedsRange = errors.New("value exceeds")

// ToUint32Size converts an int to uint32 with range validation.
func ToUint32Size(n int) (uint32, error) {
	return toUintSize[uint32](n, int64(math.MaxUint32), "uint32")
}

// ToUint16Size converts an int to uint16 with range validation.
func ToUint16Size(n int) (uint16, error) {
	return toUintSize[uint16](n, int64(math.MaxUint16), "uint16")
}

// toUintSize is a generic helper for uint size validation.
func toUintSize[T ~uint16 | ~uint32](n int, limit int64, label string) (T, error) {
	if n < 0 {
		return 0, rangeError(label, n)
	}
	// Compare directly when limit fits in int to avoid unnecessary int64 conversion.
	// For uint16: limit is math.MaxUint16 (65535), which always fits in int.
	// For uint32: limit is math.MaxUint32 (4294967295), which always fits in int on 64-bit systems.
	// On 32-bit systems, if limit > math.MaxInt, we need int64 comparison.
	if limit <= int64(math.MaxInt) {
		if n > int(limit) {
			return 0, rangeError(label, n)
		}
	} else {
		// limit doesn't fit in int (only possible on 32-bit systems with uint32),
		// but n (int) can't exceed limit in this case, so this branch is safe.
		if int64(n) > limit {
			return 0, rangeError(label, n)
		}
	}
	return T(n), nil
}

func rangeError(label string, n int) error {
	return fmt.Errorf("%w %s range: %d", errValueExceedsRange, label, n)
}
