package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestSkeletonGatedRemote404AndLocalControls(t *testing.T) {
	// 1. Remote TLS+OIDC mode (!hasLocal): /api/experimental/skeleton/batches MUST return 404.
	remoteStore := openTempStore(t)
	idp := newMockIDP(t)
	remoteTS, remoteOrigin := startOIDCServer(t, remoteStore, idp, 50, 100)
	ctx := context.Background()
	tokPlain, tokID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := remoteStore.CreateSourceWithToken(ctx, "ws_demo_a", "src_remote_skel", "svc", "prod", tokID, sha256Hex(tokPlain), "remote"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, remoteOrigin+"/api/experimental/skeleton/batches", bytes.NewReader(validBatch(t, 1)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tokPlain)
	resp, err := remoteTS.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("remote skeleton endpoint: got %d want 404", resp.StatusCode)
	}

	// 2. Local loopback mode (hasLocal): enforces per-source rate limiting and DB token revocation.
	localStore := openTempStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	localStore.SetClock(func() time.Time { return now })
	localStore.SetAuthClock(func() time.Time { return now })
	readTok := randHex(t, 32)
	writeTok := randHex(t, 32)

	localTS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unstarted")
	}))
	localOrigin := "http://" + localTS.Listener.Addr().String()
	srv, err := NewWithConfig(localStore, Config{
		Origin:          localOrigin,
		ReadToken:       readTok,
		WriteToken:      writeTok,
		RateLimitPerSec: 1,
		RateBurst:       2,
	})
	if err != nil {
		t.Fatal(err)
	}
	localTS.Config.Handler = srv
	localTS.Start()
	t.Cleanup(localTS.Close)

	srcTok, srcTokID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := localStore.CreateSourceWithToken(ctx, "ws_demo_a", "src_local_skel", "svc", "dev", srcTokID, sha256Hex(srcTok), "local"); err != nil {
		t.Fatal(err)
	}

	makeSkel := func(seq int) []byte {
		b := model.Batch{
			Version: 0,
			BatchID: fmt.Sprintf("00000000-0000-4000-8000-%012d", seq),
			Events: []model.Event{{
				EventID:        fmt.Sprintf("00000000-0000-4000-8000-%012d", seq+1000),
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        fmt.Sprintf("skel rate %d", seq),
				Attributes:     json.RawMessage(`{}`),
			}},
		}
		raw, _ := json.Marshal(b)
		return raw
	}

	// First 2 requests succeed (burst=2).
	for i := 1; i <= 2; i++ {
		st, _, body := skeletonPost(t, localTS, srcTok, makeSkel(i), "/api/experimental/skeleton/batches")
		if st != http.StatusOK {
			t.Fatalf("local skeleton #%d: got %d body=%s", i, st, body)
		}
	}
	// 3rd request hits per-source rate limit -> 429 with Retry-After.
	st, hdr, body := skeletonPost(t, localTS, srcTok, makeSkel(3), "/api/experimental/skeleton/batches")
	if st != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" || !bytes.Contains(body, []byte(`"rate_limited"`)) {
		t.Fatalf("local skeleton rate limit: got %d retry=%q body=%s", st, hdr.Get("Retry-After"), body)
	}

	// Refill limiter, revoke DB token, and verify 401.
	localStore.SetAuthClock(func() time.Time { return now.Add(time.Minute) })
	if err := localStore.RevokeSourceToken(ctx, "ws_demo_a", srcTokID); err != nil {
		t.Fatal(err)
	}
	st, _, _ = skeletonPost(t, localTS, srcTok, makeSkel(4), "/api/experimental/skeleton/batches")
	if st != http.StatusUnauthorized {
		t.Fatalf("revoked local skeleton token: got %d want 401", st)
	}
}

func TestAuthenticateWriteTransient503VsUnauthorized401(t *testing.T) {
	store := openTempStore(t)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })

	readTok := randHex(t, 32)
	writeTok := randHex(t, 32)
	srv, err := New(store, readTok, writeTok, "http://127.0.0.1:18081")
	if err != nil {
		t.Fatal(err)
	}
	tokPlain, tokID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSourceWithToken(context.Background(), "ws_demo_a", "src_auth_err", "svc", "dev", tokID, sha256Hex(tokPlain), ""); err != nil {
		t.Fatal(err)
	}

	nativePayload := nativeBody(t, "50000000-0000-4000-8000-000000000001", 1, "auth err test")
	otlpPayload, err := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{
					TimeUnixNano:   uint64(now.UnixNano()),
					SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
					Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "otlp auth err"}},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unknown token -> 401 unauthenticated.
	reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/api/v1/batches", bytes.NewReader(nativePayload))
	reqBad.Header.Set("Authorization", "Bearer "+randHex(t, 32))
	reqBad.Header.Set("Content-Type", "application/json")
	rrBad := httptest.NewRecorder()
	srv.ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusUnauthorized || !strings.Contains(rrBad.Body.String(), `"unauthenticated"`) {
		t.Fatalf("unknown token: got %d body=%s", rrBad.Code, rrBad.Body.String())
	}

	// 2. Canceled / expired context during authenticateWrite -> 503 storage_unavailable + Retry-After: 5 (NOT 401!).
	authDeniedBefore := srv.diag.authDenied.Load()
	for _, tc := range []struct {
		name  string
		path  string
		ctype string
		body  []byte
		mkCtx func() (context.Context, context.CancelFunc)
	}{
		{
			name:  "native_deadline_exceeded",
			path:  "/api/v1/batches",
			ctype: "application/json",
			body:  nativePayload,
			mkCtx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
		},
		{
			name:  "otlp_canceled",
			path:  "/v1/logs",
			ctype: "application/x-protobuf",
			body:  otlpPayload,
			mkCtx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
		},
		{
			name:  "skeleton_deadline_exceeded",
			path:  "/api/experimental/skeleton/batches",
			ctype: "application/json",
			body:  validBatch(t, 1),
			mkCtx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.mkCtx()
			defer cancel()
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081"+tc.path, bytes.NewReader(tc.body)).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+tokPlain)
			req.Header.Set("Content-Type", tc.ctype)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			if rr.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s: got %d want 503 body=%s", tc.name, rr.Code, rr.Body.String())
			}
			if rr.Header().Get("Retry-After") != "5" {
				t.Fatalf("%s: Retry-After=%q want 5", tc.name, rr.Header().Get("Retry-After"))
			}
			if !strings.Contains(rr.Body.String(), `"storage_unavailable"`) {
				t.Fatalf("%s: expected storage_unavailable, got %s", tc.name, rr.Body.String())
			}
		})
	}
	if srv.diag.authDenied.Load() != authDeniedBefore {
		t.Fatalf("transient 503 incremented auth_denied: before=%d after=%d", authDeniedBefore, srv.diag.authDenied.Load())
	}

	// 3. Closed DB (ErrStorage) -> 503 storage_unavailable + Retry-After: 5.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reqClosed := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18081/api/v1/batches", bytes.NewReader(nativePayload))
	reqClosed.Header.Set("Authorization", "Bearer "+tokPlain)
	reqClosed.Header.Set("Content-Type", "application/json")
	rrClosed := httptest.NewRecorder()
	srv.ServeHTTP(rrClosed, reqClosed)
	if rrClosed.Code != http.StatusServiceUnavailable || rrClosed.Header().Get("Retry-After") != "5" || !strings.Contains(rrClosed.Body.String(), `"storage_unavailable"`) {
		t.Fatalf("closed store auth: got %d retry=%q body=%s", rrClosed.Code, rrClosed.Header().Get("Retry-After"), rrClosed.Body.String())
	}
}

func TestLiveHubBeginNonBlockingAndTransientErrorPreservation(t *testing.T) {
	var hub liveHub
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	// Fill ws_a with 2 idle slots owned by sess_a1.
	for _, cid := range []string{"clienta0001", "clienta0002"} {
		b := hub.begin("ws_a", "sess_a1", cid, now, now, true, nil)
		if b.status != http.StatusOK {
			t.Fatalf("seed %s: %d", cid, b.status)
		}
		hub.finish("ws_a", "sess_a1", cid, false, 10)
	}

	// 1. Transient errors (ErrQueryTimeout, DeadlineExceeded, Canceled, ErrStorage, ErrBusy)
	// MUST NOT evict sess_a1's active slots.
	for _, transientErr := range []error{
		sqlite.ErrQueryTimeout,
		context.DeadlineExceeded,
		context.Canceled,
		sqlite.ErrStorage,
		sqlite.ErrBusy,
	} {
		b := hub.begin("ws_a", "sess_a2", "clienta0003", now, now, true, func(string) (bool, error) {
			return false, transientErr
		})
		if b.status != http.StatusTooManyRequests {
			t.Fatalf("transient err %v evicted active slot: got %d want 429", transientErr, b.status)
		}
	}

	// 2. Slow checkAlive in ws_a MUST NOT hold h.mu or block unrelated workspace ws_b.
	probeEntered := make(chan struct{})
	probeRelease := make(chan struct{})
	wsADone := make(chan liveBegin, 1)
	go func() {
		wsADone <- hub.begin("ws_a", "sess_a2", "clienta0003", now, now, true, func(string) (bool, error) {
			close(probeEntered)
			<-probeRelease
			return false, sqlite.ErrUnauthorized
		})
	}()
	select {
	case <-probeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("ws_a probe did not start")
	}

	// While ws_a is blocked inside checkAlive, ws_b must complete immediately!
	wsBDone := make(chan liveBegin, 1)
	go func() {
		wsBDone <- hub.begin("ws_b", "sess_b1", "clientb0001", now, now, true, nil)
	}()
	select {
	case b := <-wsBDone:
		if b.status != http.StatusOK {
			t.Fatalf("ws_b begin while ws_a probing: got %d want 200", b.status)
		}
		hub.finish("ws_b", "sess_b1", "clientb0001", false, 1)
	case <-time.After(2 * time.Second):
		close(probeRelease)
		t.Fatal("ws_b blocked by ws_a checkAlive (h.mu held across DB check)")
	}

	// Release ws_a probe returning ErrUnauthorized -> sess_a1 slots ARE evicted and sess_a2 succeeds.
	close(probeRelease)
	select {
	case b := <-wsADone:
		if b.status != http.StatusOK {
			t.Fatalf("ws_a after ErrUnauthorized eviction: got %d want 200", b.status)
		}
		hub.finish("ws_a", "sess_a2", "clienta0003", false, 1)
	case <-time.After(2 * time.Second):
		t.Fatal("ws_a did not finish")
	}

	// 3. Busy (in-flight) slot owned by sess_a2 MUST NOT be evicted even if checkAlive would return ErrUnauthorized.
	bBusy := hub.begin("ws_a", "sess_a2", "clienta0003", now, now.Add(time.Second), false, nil)
	if bBusy.status != http.StatusOK {
		t.Fatalf("mark clienta0003 busy: %d", bBusy.status)
	}
	bBusy2 := hub.begin("ws_a", "sess_a2", "clienta0004", now, now, true, nil)
	if bBusy2.status != http.StatusOK {
		t.Fatalf("mark clienta0004 busy: %d", bBusy2.status)
	}
	var probed int
	bContend := hub.begin("ws_a", "sess_a3", "clienta0005", now, now, true, func(string) (bool, error) {
		probed++
		return false, sqlite.ErrUnauthorized
	})
	if bContend.status != http.StatusTooManyRequests || probed != 0 {
		t.Fatalf("busy slots should not be probed or evicted: status=%d probed=%d", bContend.status, probed)
	}
	hub.finish("ws_a", "sess_a2", "clienta0003", false, 1)
	hub.finish("ws_a", "sess_a2", "clienta0004", false, 1)
}

func TestPerServerPartitionedSemaphores(t *testing.T) {
	store1 := openTempStore(t)
	read1 := randHex(t, 32)
	write1 := randHex(t, 32)
	srv1, err := New(store1, read1, write1, "http://127.0.0.1:18082")
	if err != nil {
		t.Fatal(err)
	}

	store2 := openTempStore(t)
	read2 := randHex(t, 32)
	write2 := randHex(t, 32)
	srv2, err := New(store2, read2, write2, "http://127.0.0.1:18083")
	if err != nil {
		t.Fatal(err)
	}

	// Sign into srv1 before saturating semPublic.
	rrLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18082/login", strings.NewReader("token="+read1))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.Header.Set("Origin", "http://127.0.0.1:18082")
	srv1.ServeHTTP(rrLogin, reqLogin)
	if rrLogin.Code != http.StatusSeeOther {
		t.Fatalf("login srv1: %d", rrLogin.Code)
	}
	sessCookie := rrLogin.Result().Cookies()[0]

	// Saturate srv1.semPublic completely.
	for i := 0; i < cap(srv1.semPublic); i++ {
		srv1.semPublic <- struct{}{}
	}
	t.Cleanup(func() {
		for len(srv1.semPublic) > 0 {
			<-srv1.semPublic
		}
	})

	// Unauthenticated public route on srv1 gets 503.
	rrPub := httptest.NewRecorder()
	srv1.ServeHTTP(rrPub, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18082/health", nil))
	if rrPub.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated public route: got %d want 503", rrPub.Code)
	}

	// Authenticated UI on srv1 MUST NOT be starved by semPublic saturation!
	rrUI := httptest.NewRecorder()
	reqUI := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18082/investigate", nil)
	reqUI.AddCookie(sessCookie)
	srv1.ServeHTTP(rrUI, reqUI)
	if rrUI.Code != http.StatusOK {
		t.Fatalf("authenticated UI starved by public saturation: got %d want 200", rrUI.Code)
	}

	// Ingest on srv1 MUST NOT be starved by semPublic saturation!
	rrIng := httptest.NewRecorder()
	reqIng := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18082/api/v1/batches", bytes.NewReader(nativeBody(t, "60000000-0000-4000-8000-000000000001", 1, "sem partition")))
	reqIng.Header.Set("Authorization", "Bearer "+write1)
	reqIng.Header.Set("Content-Type", "application/json")
	srv1.ServeHTTP(rrIng, reqIng)
	if rrIng.Code != http.StatusOK {
		t.Fatalf("ingest starved by public saturation: got %d want 200 body=%s", rrIng.Code, rrIng.Body.String())
	}

	// Separate Server instance srv2 MUST NOT be affected by srv1's saturated semPublic!
	rrOther := httptest.NewRecorder()
	srv2.ServeHTTP(rrOther, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18083/health", nil))
	if rrOther.Code != http.StatusOK {
		t.Fatalf("separate Server instance affected by srv1 semaphore: got %d want 200", rrOther.Code)
	}
}

func TestSavedViewRBACOperatorOnly(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	ts, origin := startOIDCServer(t, store, idp, 50, 100)
	ctx := context.Background()
	for _, m := range []sqlite.Membership{
		{Issuer: idp.srv.URL, Subject: "sub_op", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "sub_rd", WorkspaceID: "ws_demo_a", Role: sqlite.RoleReader, Active: true},
	} {
		if err := store.UpsertMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	opClient, csrfOp, st := oidcSignIn(t, ts, origin, idp, "sub_op", "RS256")
	if st != http.StatusOK {
		t.Fatalf("op login: %d", st)
	}
	rdClient, csrfRd, st := oidcSignIn(t, ts, origin, idp, "sub_rd", "RS256")
	if st != http.StatusOK {
		t.Fatalf("rd login: %d", st)
	}

	// Reader cannot save a view (403 Forbidden).
	saveVals := func(csrf, name string) url.Values {
		return url.Values{
			"csrf":       {csrf},
			"preset":     {"15m"},
			"severity":   {"9"},
			"source":     {"src_demo_api"},
			"view":       {name},
			"intent":     {"save_view"},
			"generation": {"1"},
			"sequence":   {"1"},
		}
	}
	code, _, _ := postForm(t, rdClient, origin, "/investigate/search", saveVals(csrfRd, "reader_view"), false)
	if code != http.StatusForbidden {
		t.Fatalf("reader save_view: got %d want 403", code)
	}

	// Operator CAN save a view (200 OK).
	code, _, body := postForm(t, opClient, origin, "/investigate/search", saveVals(csrfOp, "ops_view"), false)
	if code != http.StatusOK || !bytes.Contains(body, []byte("View saved")) {
		t.Fatalf("operator save_view: got %d body=%s", code, body)
	}

	// Reader CAN open the saved view (read-only).
	code, _, _ = postForm(t, rdClient, origin, "/investigate/search", url.Values{
		"csrf":       {csrfRd},
		"view":       {"ops_view"},
		"intent":     {"open_view"},
		"generation": {"1"},
		"sequence":   {"1"},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("reader open_view: got %d want 200", code)
	}

	// Reader CANNOT delete the saved view (403 Forbidden).
	delVals := func(csrf, name string) url.Values {
		return url.Values{
			"csrf":       {csrf},
			"view":       {name},
			"intent":     {"delete_view"},
			"generation": {"1"},
			"sequence":   {"1"},
		}
	}
	code, _, _ = postForm(t, rdClient, origin, "/investigate/search", delVals(csrfRd, "ops_view"), false)
	if code != http.StatusForbidden {
		t.Fatalf("reader delete_view: got %d want 403", code)
	}
	views, err := store.ListViews(ctx, "ws_demo_a")
	if err != nil || len(views) != 1 || views[0].Name != "ops_view" {
		t.Fatalf("view deleted by reader or missing: %+v err=%v", views, err)
	}

	// Operator CAN delete the saved view (200 OK).
	code, _, body = postForm(t, opClient, origin, "/investigate/search", delVals(csrfOp, "ops_view"), false)
	if code != http.StatusOK || !bytes.Contains(body, []byte("View deleted")) {
		t.Fatalf("operator delete_view: got %d body=%s", code, body)
	}
	views, err = store.ListViews(ctx, "ws_demo_a")
	if err != nil || len(views) != 0 {
		t.Fatalf("expected 0 views after operator delete, got %+v err=%v", views, err)
	}
}

func TestAdminSourcesCapsBoundedRenderAndAdminJS(t *testing.T) {
	store, ts, readTok, _, _ := newTestApp(t)
	origin := ts.URL
	ctx := context.Background()
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetAuthClock(func() time.Time { return now })

	client, csrf := login(t, ts, readTok)

	// Verify /assets/admin.js is served with strict CSP and application/javascript.
	jsResp, err := client.Get(origin + "/assets/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody, _ := io.ReadAll(jsResp.Body)
	jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /assets/admin.js: got %d want 200", jsResp.StatusCode)
	}
	if jsResp.Header.Get("Content-Type") != "application/javascript" {
		t.Fatalf("admin.js Content-Type=%q", jsResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(jsResp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("admin.js missing strict CSP: %q", jsResp.Header.Get("Content-Security-Policy"))
	}
	if !bytes.Contains(jsBody, []byte("minted-token-value")) || !bytes.Contains(jsBody, []byte("pagehide")) {
		t.Fatalf("admin.js missing pagehide scrub logic: %s", jsBody)
	}

	// Seed 250 tokens across 5 sources (> maxAdminRenderedTokens=200) to verify bounded render.
	for sIdx := 0; sIdx < 5; sIdx++ {
		srcID := fmt.Sprintf("src_many_%02d", sIdx)
		tokID := fmt.Sprintf("tok_many_%02d_00", sIdx)
		if err := store.CreateSourceWithToken(ctx, "ws_demo_a", srcID, "demo-svc", "dev", tokID, sha256Hex(tokID), "lbl"); err != nil {
			t.Fatal(err)
		}
		for tIdx := 1; tIdx < 50; tIdx++ {
			rtID := fmt.Sprintf("tok_many_%02d_%02d", sIdx, tIdx)
			if err := store.RotateSourceToken(ctx, "ws_demo_a", srcID, rtID, sha256Hex(rtID), "rot", nil); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Rotate one more token via POST /admin/sources and confirm:
	// - status 200, size well below 2 MiB
	// - truncation notice rendered
	// - #minted-token-value preserved
	// - external /assets/admin.js referenced with zero inline <script> tags
	code, _, body := postForm(t, client, origin, "/admin/sources", url.Values{
		"csrf":      {csrf},
		"action":    {"rotate_token"},
		"source_id": {"src_many_00"},
	}, false)
	if code != http.StatusOK {
		t.Fatalf("bounded rotate_token: got %d body=%s", code, body)
	}
	if len(body) >= model.MaxResultBytes {
		t.Fatalf("admin page exceeded 2 MiB: %d", len(body))
	}
	tokRe := regexp.MustCompile(`id="minted-token-value">([0-9a-f]{64})<`)
	if !tokRe.Match(body) {
		t.Fatalf("minted-token-value missing from bounded admin render")
	}
	if !bytes.Contains(body, []byte("Showing most recent 200 of")) {
		t.Fatalf("expected token truncation notice in bounded admin render")
	}
	if !bytes.Contains(body, []byte(`<script src="/assets/admin.js" defer></script>`)) {
		t.Fatalf("missing external admin.js script tag in admin.html")
	}
	inlineScriptRe := regexp.MustCompile(`<script(?:\s+[^>]*)?>[^<]+</script>`)
	if inlineScriptRe.Match(body) {
		t.Fatalf("admin.html must not contain inline script tags")
	}

	// Hit per-source token cap via HTTP -> 409 Conflict (token_limit).
	for i := 51; i < sqlite.MaxTokensPerSource; i++ {
		rtID := fmt.Sprintf("tok_cap_hit_%03d", i)
		if err := store.RotateSourceToken(ctx, "ws_demo_a", "src_many_00", rtID, sha256Hex(rtID), "fill", nil); err != nil {
			t.Fatalf("fill rotate %d: %v", i, err)
		}
	}
	code, _, body = postForm(t, client, origin, "/admin/sources", url.Values{
		"csrf":      {csrf},
		"action":    {"rotate_token"},
		"source_id": {"src_many_00"},
	}, false)
	if code != http.StatusConflict || !bytes.Contains(body, []byte(`"token_limit"`)) {
		t.Fatalf("token limit HTTP: got %d body=%s", code, body)
	}
}

func TestDiagnosticsDedupedAccuracyAndWorkspaceIsolation(t *testing.T) {
	store := openTempStore(t)
	idp := newMockIDP(t)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	store.SetAuthClock(func() time.Time { return now })
	idp.clock = store.AuthNow

	ts, origin := startOIDCServer(t, store, idp, 50, 100)
	ctx := context.Background()
	for _, m := range []sqlite.Membership{
		{Issuer: idp.srv.URL, Subject: "op_a", WorkspaceID: "ws_demo_a", Role: sqlite.RoleOperator, Active: true},
		{Issuer: idp.srv.URL, Subject: "op_b", WorkspaceID: "ws_demo_b", Role: sqlite.RoleOperator, Active: true},
	} {
		if err := store.UpsertMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	tokA, tokAID, err := mintSourceToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_diag_a", "svc-a", "prod", tokAID, sha256Hex(tokA), ""); err != nil {
		t.Fatal(err)
	}

	opA, _, st := oidcSignIn(t, ts, origin, idp, "op_a", "RS256")
	if st != http.StatusOK {
		t.Fatalf("op_a login: %d", st)
	}
	opB, _, st := oidcSignIn(t, ts, origin, idp, "op_b", "RS256")
	if st != http.StatusOK {
		t.Fatalf("op_b login: %d", st)
	}

	raw, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "70000000-0000-4000-8000-000000000001",
		Events: []model.Event{
			{
				EventID:        "70000000-0000-4000-8000-000000000002",
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "diag fresh 1",
				Attributes:     json.RawMessage(`{}`),
			},
			{
				EventID:        "70000000-0000-4000-8000-000000000003",
				EventTime:      now.Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        "diag fresh 2",
				Attributes:     json.RawMessage(`{}`),
			},
		},
	})

	// 1. Fresh commit: ingest_accepted=2, ingest_deduped=0.
	code, _, body := postNative(t, origin, tokA, raw, "", ts.Client())
	if code != http.StatusOK {
		t.Fatalf("fresh commit: %d %s", code, body)
	}
	getDiag := func(c *http.Client) map[string]any {
		t.Helper()
		resp, err := c.Get(origin + "/admin/diagnostics")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("diagnostics status %d body=%s", resp.StatusCode, b)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	diagA := getDiag(opA)
	if diagA["ingest_accepted"].(float64) != 2 || diagA["ingest_deduped"].(float64) != 0 {
		t.Fatalf("after fresh commit: accepted=%v deduped=%v want 2/0", diagA["ingest_accepted"], diagA["ingest_deduped"])
	}

	// 2. Exact replay: ingest_accepted stays 2, ingest_deduped increments to 1.
	code, _, _ = postNative(t, origin, tokA, raw, "", ts.Client())
	if code != http.StatusOK {
		t.Fatalf("replay commit: %d", code)
	}
	diagA = getDiag(opA)
	if diagA["ingest_accepted"].(float64) != 2 || diagA["ingest_deduped"].(float64) != 1 {
		t.Fatalf("after replay: accepted=%v deduped=%v want 2/1", diagA["ingest_accepted"], diagA["ingest_deduped"])
	}

	// 3. Operator B (ws_demo_b) must NOT see ws_demo_a's ingest/deduped counts!
	diagB := getDiag(opB)
	if diagB["workspace_id"] != "ws_demo_b" {
		t.Fatalf("diagB workspace_id=%v want ws_demo_b", diagB["workspace_id"])
	}
	if diagB["ingest_accepted"].(float64) != 0 || diagB["ingest_deduped"].(float64) != 0 ||
		diagB["ingest_rejected"].(float64) != 0 || diagB["ingest_rate_limited"].(float64) != 0 ||
		diagB["storage_pressure_rejected"].(float64) != 0 {
		t.Fatalf("ws_demo_b diagnostics leaked ws_demo_a counters: %v", diagB)
	}
}

func TestSearchPredicateTrailingTokenReturns400(t *testing.T) {
	_, ts, readTok, _, _ := newTestApp(t)
	client, csrf := login(t, ts, readTok)
	now := time.Now().UTC().Truncate(time.Microsecond)
	vals := url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"from":       {now.Add(-time.Minute).Format(time.RFC3339Nano)},
		"to":         {now.Add(time.Minute).Format(time.RFC3339Nano)},
		"severity":   {"1"},
		"path":       {"attempt"},
		"op":         {"eq"},
		"ptype":      {"integer"},
		"pval":       {"42]"},
		"generation": {"1"},
		"sequence":   {"1"},
	}
	code, _, body := postForm(t, client, ts.URL, "/investigate/search", vals, true)
	if code != http.StatusBadRequest {
		t.Fatalf("trailing bracket predicate: got %d want 400 body=%s", code, body)
	}
}
