package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/cli"
	"github.com/getledge/ledge/internal/model"
)

func TestCLIErrorsEndToEnd(t *testing.T) {
	env := setupTestEnv(t)

	// Ingest an error event into ws_demo_a so an error issue is created.
	commitEvents(t, env.store, "ws_demo_a", "src_demo_api", "60000000-0000-4000-8000-000000000001", []model.Event{{
		EventID:        "60000000-0000-4000-8000-000000000011",
		EventTime:      env.now.Add(-5 * time.Second).Format(time.RFC3339Nano),
		SeverityNumber: 17,
		SeverityText:   "ERROR",
		Message:        "cli test panic on request 42",
		Attributes:     json.RawMessage(`{"exception":{"type":"PanicError","message":"cli test panic on request 42","stacktrace":"at processJob (worker.go:128)"}}`),
	}})

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Run(context.Background(), args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. ledge errors list --format json (read token)
	code, out, errOut := runCLI(
		"errors", "list",
		"--url", env.httpSrv.URL,
		"--token-file", env.readFile,
		"--status", "open",
		"--source", "src_demo_api",
		"--limit", "20",
		"--format", "json",
	)
	if code != cli.ExitOK {
		t.Fatalf("errors list json exit=%d stderr=%s", code, errOut)
	}
	var listResp cli.ErrorIssuesResponse
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Issues) == 0 {
		t.Fatalf("decode errors list: %v out=%s", err, out)
	}
	var issueID string
	for _, iss := range listResp.Issues {
		if iss.ExceptionType == "PanicError" {
			issueID = iss.IssueID
			break
		}
	}
	if issueID == "" {
		t.Fatalf("PanicError issue not found in %+v", listResp.Issues)
	}

	// 2. ledge errors list --format table & jsonl
	code, tblOut, errOut := runCLI("errors", "list", "--url", env.httpSrv.URL, "--token-file", env.readFile, "--format", "table")
	if code != cli.ExitOK || !strings.Contains(tblOut, "ISSUE_ID") || !strings.Contains(tblOut, issueID) {
		t.Fatalf("errors list table exit=%d out=%s err=%s", code, tblOut, errOut)
	}
	code, jsonlOut, errOut := runCLI("errors", "list", "--url", env.httpSrv.URL, "--token-file", env.readFile, "--format", "jsonl")
	if code != cli.ExitOK || !strings.Contains(jsonlOut, issueID) {
		t.Fatalf("errors list jsonl exit=%d out=%s err=%s", code, jsonlOut, errOut)
	}

	// 3. ledge errors show <issue_id> (pretty & json)
	code, showOut, errOut := runCLI("errors", "show", issueID, "--url", env.httpSrv.URL, "--token-file", env.readFile, "--format", "pretty")
	if code != cli.ExitOK || !strings.Contains(showOut, "PanicError") || !strings.Contains(showOut, "worker.go:128") {
		t.Fatalf("errors show pretty exit=%d out=%s err=%s", code, showOut, errOut)
	}
	code, showJSON, errOut := runCLI("errors", "show", "--url", env.httpSrv.URL, "--token-file", env.readFile, "--format", "json", issueID)
	if code != cli.ExitOK {
		t.Fatalf("errors show json exit=%d err=%s", code, errOut)
	}
	var detResp cli.ErrorIssueDetailResponse
	if err := json.Unmarshal([]byte(showJSON), &detResp); err != nil || detResp.Issue.IssueID != issueID || !strings.Contains(detResp.Stacktrace, "worker.go:128") {
		t.Fatalf("decode errors show json: %v resp=%+v", err, detResp)
	}

	// 4. read token attempting resolve receives HTTP 403 -> ExitError (1) and never leaks token.
	code, _, denyErr := runCLI("errors", "resolve", issueID, "--url", env.httpSrv.URL, "--token-file", env.readFile)
	if code != cli.ExitError || !strings.Contains(denyErr, "403") {
		t.Fatalf("read token resolve exit=%d stderr=%s want exit=1 403", code, denyErr)
	}
	if strings.Contains(denyErr, env.readTok) {
		t.Fatal("read token leaked in stderr")
	}

	// 5. operator_read token: resolve -> ignore -> reopen lifecycle.
	for _, step := range []struct {
		cmd        string
		wantStatus string
	}{
		{"resolve", "resolved"},
		{"ignore", "ignored"},
		{"reopen", "open"},
	} {
		code, mutOut, mutErr := runCLI("errors", step.cmd, issueID, "--url", env.httpSrv.URL, "--token-file", env.opFile, "--format", "json")
		if code != cli.ExitOK {
			t.Fatalf("errors %s exit=%d stderr=%s", step.cmd, code, mutErr)
		}
		var stResp cli.ErrorIssueStatusResponse
		if err := json.Unmarshal([]byte(mutOut), &stResp); err != nil || stResp.Issue.Status != step.wantStatus {
			t.Fatalf("errors %s decode=%v resp=%+v want status=%s", step.cmd, err, stResp, step.wantStatus)
		}
	}

	// 6. Usage errors return ExitUsage (2).
	for _, badArgs := range [][]string{
		{"errors"},
		{"errors", "unknown"},
		{"errors", "list", "--status", "bogus", "--url", env.httpSrv.URL, "--token-file", env.readFile},
		{"errors", "show", "not-an-issue-id", "--url", env.httpSrv.URL, "--token-file", env.readFile},
		{"errors", "resolve", "--url", env.httpSrv.URL, "--token-file", env.opFile},
	} {
		if c, _, _ := runCLI(badArgs...); c != cli.ExitUsage {
			t.Fatalf("args %v exit=%d want %d", badArgs, c, cli.ExitUsage)
		}
	}
}
