// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/internal/support"
)

func runConfigCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fortunnels config <add-authtoken|check>")
		return 2
	}
	switch args[0] {
	case "add-authtoken":
		return runConfigAddAuthtoken(args[1:])
	case "check":
		return runConfigCheck()
	default:
		fmt.Fprintf(os.Stderr, "unknown config command: %s\n", args[0])
		return 2
	}
}

const addAuthtokenUsage = "usage: fortunnels config add-authtoken <token> | --stdin | --file <path>"

func runConfigAddAuthtoken(args []string) int {
	source, err := parseAuthtokenSource(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, addAuthtokenUsage)
		return 2
	}
	token, err := source.read()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	path, err := config.DefaultConfigPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	if err := config.SaveAuthtoken(path, token); err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	if source.argument != "" {
		fmt.Fprintln(os.Stderr, support.TerminalEmoji("⚠️  ")+"The token was passed as an argument, so it may remain in your shell history; "+
			"use --stdin or --file next time.")
	}
	fmt.Printf("Authtoken saved to %s\n", path)
	return 0
}

var errAuthtokenSource = errors.New("give the token as one argument, with --stdin or with --file")

// authtokenSource is where add-authtoken reads the token from: exactly one of
// a command-line argument, stdin or a file.
type authtokenSource struct {
	argument  string
	fromStdin bool
	file      string
}

func parseAuthtokenSource(args []string) (authtokenSource, error) {
	fs := flag.NewFlagSet("config add-authtoken", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var source authtokenSource
	fs.BoolVar(&source.fromStdin, "stdin", false, "read the token from stdin (hidden prompt on a terminal)")
	fs.StringVar(&source.file, "file", "", "read the token from a file")
	if err := fs.Parse(args); err != nil {
		return authtokenSource{}, err
	}
	if fs.NArg() > 1 {
		return authtokenSource{}, errAuthtokenSource
	}
	if fs.NArg() == 1 {
		source.argument = fs.Arg(0)
	}
	sources := 0
	for _, set := range []bool{source.argument != "", source.fromStdin, source.file != ""} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return authtokenSource{}, errAuthtokenSource
	}
	return source, nil
}

func (s authtokenSource) read() (string, error) {
	switch {
	case s.fromStdin:
		return support.ReadSecretStdin("authtoken")
	case s.file != "":
		return support.ReadSecretFile(s.file)
	default:
		return s.argument, nil
	}
}

func runConfigCheck() int {
	path, err := config.DefaultConfigPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	if _, statErr := os.Stat(path); statErr != nil {
		if os.IsNotExist(statErr) {
			fmt.Fprintf(os.Stderr, "No configuration file at %s\n", path)
			return 1
		}
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), statErr)
		return 1
	}
	fc, err := config.LoadFileConfig(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	if err := config.ValidateFileConfig(fc); err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", support.TerminalEmoji("❌ "), err)
		return 1
	}
	fmt.Printf("Valid configuration file at %s\n", path)
	return 0
}
