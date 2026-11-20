// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func parseRecoveryTestFlags(t *testing.T, args ...string) (*Config, error) {
	t.Helper()
	oldArgs, oldFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = oldArgs, oldFlags })
	os.Args = append([]string{"fortunnels"}, args...)
	flag.CommandLine = flag.NewFlagSet("fortunnels", flag.ContinueOnError)
	return Parse()
}

func TestParse_RejectsRemovedRecoveryFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--keep-tunnel", "http", "8080"},
		{"--tunnel-id=x"},
		{"--tunnel-id", "x"},
	} {
		_, err := parseRecoveryTestFlags(t, append([]string{"--token=fixture"}, args...)...)
		require.ErrorContains(t, err, "flag provided but not defined", args)
	}
}
