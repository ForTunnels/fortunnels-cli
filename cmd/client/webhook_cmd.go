// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fortunnels/client/internal/config"
	"github.com/fortunnels/client/internal/support"
	"github.com/fortunnels/client/internal/webhookapi"
)

// Exit codes for the webhook CLI family. Stable contract documented in
// docs/api/webhook-test-openapi.yaml and the FKB.
const (
	exitOK    = 0 // match or success
	exitFail  = 1 // assertion or wait timeout
	exitError = 2 // auth/config/transport/API error
)

// envWebhookToken is the documented environment token source.
const envWebhookToken = "FORTUNNELS_API_TOKEN"

// envAPIURL overrides the default API base URL in local/dev stacks.
const envAPIURL = "FORTUNNELS_API_URL"

// maxServerWaitMS is the server-side wait ceiling; longer CLI waits retry.
const maxServerWaitMS = 30000

// runWebhookCommand dispatches the fortunnels webhook subcommands.
func runWebhookCommand(args []string) int {
	if len(args) == 0 {
		printWebhookUsage(os.Stderr)
		return exitError
	}
	switch args[0] {
	case "send":
		return runWebhookSend(args[1:])
	case "events":
		return runWebhookEvents(args[1:])
	case "wait":
		return runWebhookWaitOrAssert(args[1:], false)
	case "assert":
		return runWebhookWaitOrAssert(args[1:], true)
	case "clear":
		return runWebhookClear(args[1:])
	case "mock":
		return runWebhookMock(args[1:])
	case "help", "-h", "--help":
		printWebhookUsage(os.Stdout)
		return exitOK
	default:
		fmt.Fprintf(os.Stderr, "unknown webhook command: %s\n", args[0])
		printWebhookUsage(os.Stderr)
		return exitError
	}
}

func printWebhookUsage(w *os.File) {
	fmt.Fprintln(w, `usage: fortunnels webhook <command> [flags]

Send test webhook events, wait for and assert on captured events, clear test
data, and manage mock rules via a scoped API token.

Commands:
  send        Send one test event to an endpoint
  events list List captured events for an endpoint
  wait        Wait for a matching event (exit 0 match, 1 timeout)
  assert      Wait for a matching event and assert its status (exit 0/1)
  clear       Delete (or dry-run count) test-generated events
  mock        Manage Stage 7 mock rules (list|create|update|delete)

Token sources: --api-token flag or FORTUNNELS_API_TOKEN. The token is never
printed. Exit codes: 0 success/match, 1 wait/assert timeout, 2 API/transport
error.

Run 'fortunnels webhook <command> --help' for command flags.`)
}

// webhookFlags holds the shared API connection flags.
type webhookFlags struct {
	apiToken string
	apiURL   string
}

func (f *webhookFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.apiToken, "api-token", "", "webhook-test API token (or "+envWebhookToken+")")
	fs.StringVar(&f.apiURL, "api-url", os.Getenv(envAPIURL), "API base URL (default "+webhookapi.DefaultBaseURL+")")
}

func (f *webhookFlags) client() (*webhookapi.Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(f.apiURL), "/")
	if baseURL == "" {
		baseURL = webhookapi.DefaultBaseURL
	}
	// The bearer token goes to this URL, so it gets the same scheme check as
	// the tunnel server URL: https, or http only for a local host.
	if err := config.ValidateServerURL(baseURL); err != nil {
		return nil, fmt.Errorf("invalid API URL (--api-url or %s): %w", envAPIURL, err)
	}
	token := f.apiToken
	if strings.TrimSpace(token) != "" {
		fmt.Fprintf(os.Stderr, "⚠️  --api-token was provided via CLI and is visible to other local users in process listings and shell history; prefer %s\n", envWebhookToken)
	} else {
		token = os.Getenv(envWebhookToken)
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("no API token: pass --api-token or set %s", envWebhookToken)
	}
	return webhookapi.NewWebhookClient(baseURL, token), nil
}

// terminalSafe strips control characters from a server-supplied value before
// it is printed, so API responses cannot forge output lines or emit terminal
// escape sequences.
func terminalSafe(value string) string {
	return support.SanitizeTerminalText(value)
}

func webhookErrorExit(what string, err error) int {
	if webhookapi.IsAuth(err) {
		fmt.Fprintf(os.Stderr, "❌ %s: %v\n", what, err)
		return exitError
	}
	fmt.Fprintf(os.Stderr, "❌ %s: %v\n", what, err)
	return exitError
}

// --- send ----------------------------------------------------------------

func runWebhookSend(args []string) int {
	fs := flag.NewFlagSet("webhook send", flag.ExitOnError)
	var (
		common      webhookFlags
		endpoint    = fs.String("endpoint", "", "endpoint id")
		method      = fs.String("method", "POST", "HTTP method")
		path        = fs.String("path", "/", "request path")
		query       = fs.String("query", "", "raw query string")
		contentType = fs.String("content-type", "", "Content-Type header")
		body        = fs.String("body", "", "request body")
		runID       = fs.String("run-id", "", "run id (tags the event webhook-run:<run>)")
		headers     = multiFlag{}
	)
	fs.Var(&headers, "header", "extra header in Name:value form (repeatable)")
	common.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *endpoint == "" {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook send --endpoint <id> [flags]")
		return exitError
	}
	client, err := common.client()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}
	headerMap := map[string]string{}
	for _, h := range headers {
		key, value, ok := strings.Cut(h, ":")
		if !ok {
			fmt.Fprintf(os.Stderr, "invalid header %q (want Name:value)\n", h)
			return exitError
		}
		headerMap[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	result, err := client.Send(context.Background(), &webhookapi.SendRequest{
		EndpointID: *endpoint,
		Request: webhookapi.SendRequestReq{
			Method: *method, Path: *path, RawQuery: *query,
			ContentType: *contentType, Headers: headerMap, Body: *body,
		},
		RunID: *runID,
	})
	if err != nil {
		return webhookErrorExit("send failed", err)
	}
	fmt.Printf("event_id=%s delivered=%v", terminalSafe(result.EventID), result.Delivered)
	if result.DownstreamStatus != nil {
		fmt.Printf(" status=%d", *result.DownstreamStatus)
	}
	if result.Notes != "" {
		fmt.Printf(" notes=%s", terminalSafe(result.Notes))
	}
	fmt.Println()
	return exitOK
}

// --- events list ----------------------------------------------------------

func runWebhookEvents(args []string) int {
	if len(args) == 0 || args[0] != "list" {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook events list --endpoint <id> [--cursor ...] [--limit ...]")
		return exitError
	}
	fs := flag.NewFlagSet("webhook events list", flag.ExitOnError)
	var (
		common webhookFlags
		ep     = fs.String("endpoint", "", "endpoint id")
		cursor = fs.String("cursor", "", "opaque pagination cursor")
		limit  = fs.Int("limit", 50, "max events per page")
	)
	common.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return exitError
	}
	if *ep == "" {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook events list --endpoint <id>")
		return exitError
	}
	client, err := common.client()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}
	page, err := client.ListEvents(context.Background(), *ep, *cursor, *limit)
	if err != nil {
		return webhookErrorExit("list failed", err)
	}
	for i := range page.Events {
		ev := page.Events[i]
		fmt.Printf("%s %s %s %d %s\n", terminalSafe(ev.Timestamp), terminalSafe(ev.Method), terminalSafe(ev.Path), ev.Status, terminalSafe(ev.ID))
	}
	if page.NextCursor != "" {
		fmt.Printf("next_cursor=%s\n", terminalSafe(page.NextCursor))
	}
	fmt.Printf("total=%d\n", len(page.Events))
	return exitOK
}

// --- wait / assert --------------------------------------------------------

func runWebhookWaitOrAssert(args []string, assert bool) int {
	name := "wait"
	if assert {
		name = "assert"
	}
	fs := flag.NewFlagSet("webhook "+name, flag.ExitOnError)
	var (
		common     webhookFlags
		ep         = fs.String("endpoint", "", "endpoint id")
		cursor     = fs.String("cursor", "", "opaque cursor to resume from")
		timeoutMS  = fs.Int("timeout", 30000, "total wait timeout in ms")
		method     = fs.String("method", "", "match method")
		path       = fs.String("path", "", "match path")
		status     = fs.Int("status", 0, "match status code")
		tags       = multiFlag{}
		headers    = multiFlag{}
		bodyPoints = multiFlag{}
		bodyValues = multiFlag{}
		assertStat = fs.Int("assert-status", 0, "assert matched event status (assert only)")
	)
	fs.Var(&tags, "tag", "match tag (repeatable)")
	fs.Var(&headers, "header", "match header in Name:value form (repeatable)")
	fs.Var(&bodyPoints, "body-pointer", "match JSON Pointer in masked body (repeatable)")
	fs.Var(&bodyValues, "body-value", "expected value for --body-pointer (repeatable)")
	common.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *ep == "" {
		fmt.Fprintf(os.Stderr, "usage: fortunnels webhook %s --endpoint <id> [--timeout <ms>] [matcher flags]\n", name)
		return exitError
	}
	if *timeoutMS <= 0 || *timeoutMS > 30*60*1000 {
		fmt.Fprintf(os.Stderr, "invalid timeout %d ms (1..1800000)\n", *timeoutMS)
		return exitError
	}
	matcher, err := buildWebhookMatcher(*method, *path, *status, tags, headers, bodyPoints, bodyValues)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitError
	}

	client, err := common.client()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutMS)*time.Millisecond)
	defer cancel()
	resp, err := pollWebhookEvent(ctx, client, webhookapi.WaitRequest{
		EndpointID: *ep, Cursor: *cursor, TimeoutMS: maxServerWaitMS, Matcher: matcher,
	})
	if webhookWaitExpired(ctx, resp, err) {
		fmt.Fprintf(os.Stderr, "no matching event within %d ms\n", *timeoutMS)
		return exitFail
	}
	if err != nil {
		return webhookErrorExit(name+" failed", err)
	}
	ev := resp.Event
	if assert && *assertStat != 0 && ev.Status != *assertStat {
		fmt.Fprintf(os.Stderr, "assertion failed: status=%d want=%d event_id=%s\n", ev.Status, *assertStat, terminalSafe(ev.ID))
		return exitFail
	}
	fmt.Printf("matched event_id=%s method=%s path=%s status=%d\n", terminalSafe(ev.ID), terminalSafe(ev.Method), terminalSafe(ev.Path), ev.Status)
	if resp.Cursor != "" {
		fmt.Printf("cursor=%s\n", terminalSafe(resp.Cursor))
	}
	return exitOK
}

func webhookWaitExpired(ctx context.Context, resp webhookapi.WaitResponse, err error) bool {
	if err == nil {
		return !resp.Matched || resp.Event == nil
	}
	return errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// pollWebhookEvent retries server-side timeouts within the command deadline.
func pollWebhookEvent(ctx context.Context, client *webhookapi.Client, req webhookapi.WaitRequest) (webhookapi.WaitResponse, error) {
	deadline, _ := ctx.Deadline()
	step := req.TimeoutMS
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		req.TimeoutMS = waitSliceMS(time.Until(deadline), step)
		resp, err := client.Wait(ctx, req)
		if !webhookapi.IsTimeout(err) {
			return resp, err
		}
		if req.TimeoutMS == step && time.Until(deadline) > backoff {
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
				backoff = min(backoff*2, 2*time.Second)
			}
		}
	}
	return webhookapi.WaitResponse{}, ctx.Err()
}

// waitSliceMS is the server-side wait of the next request: the time left until
// the deadline, capped at step. The server reads 0 as "use the maximum wait",
// so a remainder below one millisecond still asks for 1 ms.
func waitSliceMS(remaining time.Duration, step int) int {
	return max(min(int(remaining.Milliseconds()), step), 1)
}

// --- clear ----------------------------------------------------------------

// buildWebhookMatcher assembles the wait/assert matcher payload from CLI flags.
func buildWebhookMatcher(method, path string, status int, tags, headers, bodyPoints, bodyValues multiFlag) (map[string]any, error) {
	matcher := map[string]any{}
	if method != "" {
		matcher["method"] = method
	}
	if path != "" {
		matcher["path"] = path
	}
	if status != 0 {
		matcher["status"] = status
	}
	if len(tags) > 0 {
		matcher["tags"] = tags
	}
	var headerList []map[string]string
	for _, h := range headers {
		key, value, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("invalid header matcher %q (want Name:value)", h)
		}
		headerList = append(headerList, map[string]string{"name": strings.TrimSpace(key), "value": strings.TrimSpace(value)})
	}
	if len(headerList) > 0 {
		matcher["headers"] = headerList
	}
	if len(bodyPoints) != len(bodyValues) {
		return nil, fmt.Errorf("--body-pointer and --body-value must be paired")
	}
	var bodyList []map[string]string
	for i, p := range bodyPoints {
		bodyList = append(bodyList, map[string]string{"pointer": p, "value": bodyValues[i]})
	}
	if len(bodyList) > 0 {
		matcher["body"] = bodyList
	}
	return matcher, nil
}

func runWebhookClear(args []string) int {
	fs := flag.NewFlagSet("webhook clear", flag.ExitOnError)
	var (
		common webhookFlags
		ep     = fs.String("endpoint", "", "endpoint id")
		runID  = fs.String("run-id", "", "only clear events for this run id")
		from   = fs.String("from", "", "RFC3339 lower bound")
		to     = fs.String("to", "", "RFC3339 upper bound")
		dryRun = fs.Bool("dry-run", false, "count without deleting")
	)
	common.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *ep == "" {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook clear --endpoint <id> [--run-id ...] [--dry-run]")
		return exitError
	}
	client, err := common.client()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}
	resp, err := client.Clear(context.Background(), webhookapi.ClearRequest{
		EndpointID: *ep, RunID: *runID, From: *from, To: *to, DryRun: *dryRun,
	})
	if err != nil {
		return webhookErrorExit("clear failed", err)
	}
	if resp.DryRun {
		fmt.Printf("dry-run: %d test events would be cleared\n", resp.Count)
	} else {
		fmt.Printf("cleared %d test events\n", resp.Count)
	}
	return exitOK
}

// --- mock ----------------------------------------------------------------

func runWebhookMock(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook mock <list|create|update|delete> [flags]")
		return exitError
	}
	switch args[0] {
	case "list":
		return runWebhookMockList(args[1:])
	case "create":
		return runWebhookMockCreate(args[1:])
	case "update":
		return runWebhookMockUpdate(args[1:])
	case "delete":
		return runWebhookMockDelete(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown mock command: %s\n", args[0])
		return exitError
	}
}

func runWebhookMockList(args []string) int {
	fs := flag.NewFlagSet("webhook mock list", flag.ExitOnError)
	var (
		common webhookFlags
		ep     = fs.String("endpoint", "", "endpoint id")
	)
	common.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *ep == "" {
		fmt.Fprintln(os.Stderr, "usage: fortunnels webhook mock list --endpoint <id>")
		return exitError
	}
	client, err := common.client()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return exitError
	}
	rules, err := client.ListMock(context.Background(), *ep)
	if err != nil {
		return webhookErrorExit("mock list failed", err)
	}
	for i := range rules {
		r := rules[i]
		fmt.Printf("%s pri=%d enabled=%v method=%s path=%s status=%d\n",
			terminalSafe(r.ID), r.Priority, r.Enabled, terminalSafe(r.Method), terminalSafe(r.Path), r.Response.Status)
	}
	fmt.Printf("total=%d\n", len(rules))
	return exitOK
}
