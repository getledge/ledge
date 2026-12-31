package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getledge/ledge/internal/server"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestOTLPServiceSafeDisable(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"-events", "2"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"otlp":"disabled"`) {
		t.Fatalf("stdout=%s", out.String())
	}
}

func TestOTLPServiceEndToEnd(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(filepath.Join(dir, "ledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	b1, b2 := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(b1)
	_, _ = rand.Read(b2)
	readTok, writeTok := hex.EncodeToString(b1), hex.EncodeToString(b2)

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv, err := server.New(store, readTok, writeTok, "http://"+ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv
	ts.Start()
	defer ts.Close()

	tokFile := filepath.Join(dir, "write.token")
	if err := os.WriteFile(tokFile, []byte(writeTok), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"-endpoint", ts.URL, "-token-file", tokFile, "-events", "3"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("json %s: %v", out.String(), err)
	}
	if res["otlp"] != "enabled" || res["flush_ok"] != true || res["shut_ok"] != true {
		t.Fatalf("unexpected result: %v", res)
	}
	if res["redacted"].(float64) < 3 {
		t.Fatalf("expected password redaction count >= 3, got %v", res["redacted"])
	}
}
