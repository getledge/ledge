package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getledge/ledge/internal/emitter"
	"github.com/getledge/ledge/internal/model"
	"github.com/getledge/ledge/internal/storage/sqlite"
)

func TestReadinessMVPBaseline(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	stateDir := filepath.Join(baseDir, "state")
	backupDir := filepath.Join(baseDir, "backups")
	restoreDir := filepath.Join(baseDir, "restored")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(stateDir, "ledge.db")
	store, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("open baseline store: %v", err)
	}
	defer store.Close()

	// Avoid host disk-free variance interfering with deterministic baseline assertions.
	store.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
		return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
	})

	frozen := time.Now().UTC().Truncate(time.Second)
	var curClock atomic.Value
	curClock.Store(frozen)
	nowFn := func() time.Time { return curClock.Load().(time.Time) }
	store.SetClock(nowFn)
	store.SetAuthClock(nowFn)

	// Register operator membership (verified in backup/restore sentinels) and
	// the two additional generic sources in ws_demo_a so all 3 baseline sources exist:
	// src_demo_api (seeded by migrate), src_demo_worker, src_demo_orders.
	if err := store.UpsertMembership(ctx, sqlite.Membership{
		Issuer:      "https://idp.example.invalid",
		Subject:     "op-readiness-1",
		WorkspaceID: "ws_demo_a",
		Role:        sqlite.RoleOperator,
		Active:      true,
	}); err != nil {
		t.Fatalf("upsert membership: %v", err)
	}
	workerTok := randHex(t, 32)
	ordersTok := randHex(t, 32)
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_demo_worker", "demo-worker", "staging", "tok_worker_1", sha256Hex(workerTok), "baseline-worker"); err != nil {
		t.Fatalf("create src_demo_worker: %v", err)
	}
	if err := store.CreateSourceWithToken(ctx, "ws_demo_a", "src_demo_orders", "demo-orders", "staging", "tok_orders_1", sha256Hex(ordersTok), "baseline-orders"); err != nil {
		t.Fatalf("create src_demo_orders: %v", err)
	}

	// 1. Seed 50,000 events (~1 KiB average) across 3 generic sources in ws_demo_a
	//    plus 50 isolation events in ws_demo_b.
	const baselineEvents = 50000
	const isolationEvents = 50
	const expiringPrefix = 500

	seedStart := time.Now()
	sourcesA := []string{"src_demo_api", "src_demo_worker", "src_demo_orders"}
	attrPad := strings.Repeat("a", 860) // ~940B structured JSON attrs + ~85B message => ~1,025B (~1 KiB) avg event
	rows := make([]sqlite.BaselineSeedRow, 0, baselineEvents+isolationEvents)

	var totalApproxBytes int64
	spanStart := frozen.Add(-5 * 24 * time.Hour)
	spanDur := 5 * 24 * time.Hour
	step := spanDur / time.Duration(baselineEvents)

	for i := 0; i < baselineEvents; i++ {
		src := sourcesA[i%3]
		var evTime, recvTime time.Time
		var msg, attrs string

		switch {
		case i < expiringPrefix:
			// Near the 7-day retention edge so advancing clock by +2h cleanly expires exactly 500 rows.
			evTime = frozen.Add(-6*24*time.Hour - 23*time.Hour + time.Duration(i)*time.Second)
			recvTime = evTime
			msg = fmt.Sprintf("synthetic baseline expiring common worker archive checkpoint completed batch-%d", i%50)
			attrs = fmt.Sprintf(`{"task":{"attempt":%d,"kind":"archive","ok":true},"latency_ms":12.5,"idx":%d,"detail":"%s"}`, i%5, i, attrPad)
		case i >= baselineEvents-600:
			// Recent 15-minute representative investigation window.
			offset := time.Duration(baselineEvents-i) * time.Second
			evTime = frozen.Add(-offset)
			recvTime = frozen.Add(-time.Second)
			msg = fmt.Sprintf("synthetic baseline representative checkout common request completed cleanly rare-%d", i%20)
			attrs = fmt.Sprintf(`{"task":{"attempt":%d,"kind":"checkout","ok":true},"latency_ms":42.5,"idx":%d,"detail":"%s"}`, i%4, i, attrPad)
		default:
			evTime = spanStart.Add(step * time.Duration(i))
			recvTime = evTime
			msg = fmt.Sprintf("synthetic baseline historical common background sync completed cleanly rare-%d", i%1000)
			attrs = fmt.Sprintf(`{"task":{"attempt":%d,"kind":"sync","ok":true},"latency_ms":18.2,"idx":%d,"detail":"%s"}`, i%5, i, attrPad)
		}

		totalApproxBytes += int64(len(msg) + len(attrs))
		rows = append(rows, sqlite.BaselineSeedRow{
			WorkspaceID:    "ws_demo_a",
			SourceID:       src,
			BatchID:        fmt.Sprintf("10000000-0000-4000-8000-%012d", i/200+1),
			EventID:        fmt.Sprintf("10000001-%04x-4000-8000-%012d", (i>>16)&0xffff, i+1),
			EventTimeMicro: evTime.UnixMicro(),
			ReceivedMicro:  recvTime.UnixMicro(),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        msg,
			AttributesJSON: attrs,
		})
	}
	for i := 0; i < isolationEvents; i++ {
		evTime := frozen.Add(-time.Duration(i+5) * time.Second)
		rows = append(rows, sqlite.BaselineSeedRow{
			WorkspaceID:    "ws_demo_b",
			SourceID:       "src_demo_worker",
			BatchID:        "10000000-0000-4000-8000-999999999999",
			EventID:        fmt.Sprintf("10000002-0000-4000-8000-%012d", i+1),
			EventTimeMicro: evTime.UnixMicro(),
			ReceivedMicro:  frozen.Add(-time.Second).UnixMicro(),
			SeverityNumber: 17,
			SeverityText:   "ERROR",
			Message:        "wsb_isolated_only_marker synthetic workspace b event",
			AttributesJSON: `{"task":{"attempt":2,"kind":"checkout","ok":true},"workspace_marker":"b"}`,
		})
	}

	wmAfterSeed, err := store.SeedBaselineRows(ctx, rows)
	if err != nil {
		t.Fatalf("seed 50k baseline: %v", err)
	}
	rows = nil
	runtime.GC()
	avgEventBytes := totalApproxBytes / baselineEvents
	t.Logf("baseline_seed: events=%d isolation=%d avg_bytes=%d watermark=%d elapsed=%s",
		baselineEvents, isolationEvents, avgEventBytes, wmAfterSeed, time.Since(seedStart))

	// Spin up full HTTP server on loopback with local synthetic read/write tokens.
	readTok := randHex(t, 32)
	writeTok := randHex(t, 32)

	var srv *Server
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	origin := "http://" + ts.Listener.Addr().String()
	srv, err = NewWithConfig(store, Config{
		Origin:     origin,
		ReadToken:  readTok,
		WriteToken: writeTok,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ts.Start()
	defer ts.Close()

	client, csrf := login(t, ts, readTok)

	// 2. Representative historical queries via HTTP: measure first-page p95 < 1s, max <= 5s,
	//    and prove matches are returned + workspace B isolation holds.
	fromRecent := frozen.Add(-15 * time.Minute).Format(time.RFC3339Nano)
	toRecent := frozen.Add(time.Second).Format(time.RFC3339Nano)

	repQueries := []struct {
		name string
		vals func() url.Values
	}{
		{
			name: "source_time",
			vals: func() url.Values {
				v := baseSearchForm(csrf, fromRecent, toRecent)
				v.Add("source", "src_demo_api")
				return v
			},
		},
		{
			name: "source_time_fts",
			vals: func() url.Values {
				v := baseSearchForm(csrf, fromRecent, toRecent)
				v.Add("source", "src_demo_worker")
				v.Add("term", "representative")
				return v
			},
		},
		{
			name: "source_time_fts_typed_preds",
			vals: func() url.Values {
				v := baseSearchForm(csrf, fromRecent, toRecent)
				v.Add("source", "src_demo_orders")
				v.Add("term", "checkout")
				v.Add("path", "task.attempt")
				v.Add("op", "eq")
				v.Add("ptype", "integer")
				v.Add("pval", "2")
				v.Add("path", "task.ok")
				v.Add("op", "eq")
				v.Add("ptype", "boolean")
				v.Add("pval", "true")
				return v
			},
		},
		{
			name: "multi_source_fts_typed",
			vals: func() url.Values {
				v := baseSearchForm(csrf, fromRecent, toRecent)
				v.Add("source", "src_demo_api")
				v.Add("source", "src_demo_worker")
				v.Add("source", "src_demo_orders")
				v.Add("term", "representative")
				v.Add("path", "task.kind")
				v.Add("op", "eq")
				v.Add("ptype", "string")
				v.Add("pval", "checkout")
				return v
			},
		},
	}

	cursorRe := regexp.MustCompile(`name="cursor" value="([^"]+)"`)
	var preBackupCursor string
	var queryLatencies []time.Duration
	const queryRounds = 5 // 20 representative HTTP queries total
	for round := 0; round < queryRounds; round++ {
		for _, rq := range repQueries {
			start := time.Now()
			code, _, body := postForm(t, client, origin, "/investigate/search", rq.vals(), true)
			d := time.Since(start)
			if code != http.StatusOK {
				t.Fatalf("representative query %s failed: status=%d elapsed=%s body=%s", rq.name, code, d, string(body))
			}
			if d > 5*time.Second {
				t.Fatalf("representative query %s exceeded 5s ceiling: %s", rq.name, d)
			}
			if !bytes.Contains(body, []byte("synthetic baseline representative")) {
				t.Fatalf("representative query %s returned no matching rows", rq.name)
			}
			if bytes.Contains(body, []byte("wsb_isolated_only_marker")) {
				t.Fatalf("representative query %s leaked ws_demo_b row", rq.name)
			}
			if preBackupCursor == "" && rq.name == "multi_source_fts_typed" {
				if m := cursorRe.FindSubmatch(body); m != nil {
					preBackupCursor = string(m[1])
				}
			}
			queryLatencies = append(queryLatencies, d)
		}
	}
	if preBackupCursor == "" {
		t.Fatal("expected multi_source_fts_typed (>200 matching rows) to produce a pagination cursor")
	}

	qP95 := durationPercentile(queryLatencies, 0.95)
	qMax := maxDuration(queryLatencies)
	t.Logf("historical_queries: samples=%d p95=%s max=%s", len(queryLatencies), qP95, qMax)
	if qP95 >= time.Second {
		t.Fatalf("historical first-page p95 %s >= 1s", qP95)
	}
	if qMax > 5*time.Second {
		t.Fatalf("historical max %s > 5s", qMax)
	}

	// Cross-workspace negative check via HTTP search.
	isoVals := baseSearchForm(csrf, fromRecent, toRecent)
	isoVals.Add("term", "wsb_isolated_only_marker")
	code, _, body := postForm(t, client, origin, "/investigate/search", isoVals, true)
	if code != http.StatusOK || bytes.Contains(body, []byte("synthetic workspace b event")) || bytes.Contains(body, []byte("<tr")) || !bytes.Contains(body, []byte("No matching events")) {
		t.Fatalf("workspace isolation search failed: status=%d body=%s", code, string(body))
	}

	// 3. Broad query honestly returns 422 query_too_broad (VM-step budget enforced).
	broadVals := baseSearchForm(csrf, frozen.Add(-6*24*time.Hour).Format(time.RFC3339Nano), frozen.Format(time.RFC3339Nano))
	broadVals.Add("term", "common")
	broadVals.Add("path", "task.attempt")
	broadVals.Add("op", "eq")
	broadVals.Add("ptype", "integer")
	broadVals.Add("pval", "999")
	broadStart := time.Now()
	bCode, bHdr, bBody := postForm(t, client, origin, "/investigate/search", broadVals, true)
	broadElapsed := time.Since(broadStart)
	t.Logf("broad_query: status=%d notice=%q elapsed=%s", bCode, bHdr.Get("X-Notice"), broadElapsed)
	if bCode != http.StatusUnprocessableEntity || bHdr.Get("X-Notice") != "query_too_broad" {
		t.Fatalf("broad query expected 422 query_too_broad, got status=%d notice=%q body=%s", bCode, bHdr.Get("X-Notice"), string(bBody))
	}
	if broadElapsed > 5*time.Second {
		t.Fatalf("broad query exceeded 5s ceiling: %s", broadElapsed)
	}

	// 4. Native SDK slog handler overhead (p95 < 1ms) + 500-event burst (50/s x 10s equivalent)
	//    + Live visibility (< 2s) + canary redaction + 48h idempotent replay.
	// Use real wall clock during SDK burst so SDK time.Now() timestamps match server time.
	store.SetClock(func() time.Time { return time.Now().UTC() })
	store.SetAuthClock(func() time.Time { return time.Now().UTC() })

	// Start Live tail before burst so we measure Live visibility latency on new events.
	liveClientID := "readiness01"
	liveStartVals := url.Values{
		"csrf":     {csrf},
		"intent":   {"start"},
		"client":   {liveClientID},
		"live_gen": {"1"},
		"severity": {"1"},
		"source":   {"src_demo_worker"},
	}
	lCode, lHdr, lBody := postForm(t, client, origin, "/investigate/live", liveStartVals, true)
	if lCode != http.StatusOK {
		t.Fatalf("live start failed: status=%d body=%s", lCode, string(lBody))
	}
	liveCurRecv := lHdr.Get("X-Live-Cursor-Received")
	liveCurID := lHdr.Get("X-Live-Cursor-Id")
	liveAsOf := lHdr.Get("X-Live-As-Of")

	canaryVal := "synthetic-canary-" + randHex(t, 12)
	const positiveBurstMarker = "burst_verified_marker_slice11"
	h, err := emitter.NewWithConfig(emitter.Config{
		Endpoint: origin + emitter.NativePath,
		Token:    workerTok,
		Secrets:  []string{canaryVal},
		Level:    slog.LevelInfo,
	})
	if err != nil {
		t.Fatalf("emitter init: %v", err)
	}
	logger := slog.New(h).With("component", "demo-worker", "secret_tag", canaryVal)

	const burstCount = 500
	handleDurs := make([]time.Duration, 0, burstCount)
	burstEmitStart := time.Now()
	for i := 0; i < burstCount; i++ {
		t0 := time.Now()
		logger.Info(fmt.Sprintf("%s seq-%04d leak=%s", positiveBurstMarker, i, canaryVal),
			slog.Group("req", "id", fmt.Sprintf("req-%04d", i), "password", canaryVal),
			"attempt", i%3,
			"ok", true,
		)
		handleDurs = append(handleDurs, time.Since(t0))
	}
	handleP95 := durationPercentile(handleDurs, 0.95)
	handleMax := maxDuration(handleDurs)

	flushCtx, flushCancel := context.WithTimeout(ctx, 10*time.Second)
	flushErr := h.Flush(flushCtx)
	flushCancel()
	closeCtx, closeCancel := context.WithTimeout(ctx, 5*time.Second)
	closeErr := h.Close(closeCtx)
	closeCancel()

	st := h.Stats()
	t.Logf("sdk_burst: race=%v events=%d handle_p95=%s handle_max=%s sent_batches=%d acked=%d dropped=%d retries=%d shutdown_unsent=%d",
		raceDetectorEnabled, burstCount, handleP95, handleMax, st.SentBatches, st.AckedEvents, st.TotalDropped(), st.Retries, st.ShutdownUnsent)
	if flushErr != nil || closeErr != nil {
		t.Fatalf("sdk flush/close error: flush=%v close=%v stats=%+v", flushErr, closeErr, st)
	}
	if !raceDetectorEnabled && handleP95 >= time.Millisecond {
		t.Fatalf("sdk handler p95 %s >= 1ms", handleP95)
	}
	if raceDetectorEnabled && handleP95 >= 10*time.Millisecond {
		t.Fatalf("sdk handler p95 under -race %s >= 10ms", handleP95)
	}
	if st.Handled != burstCount || st.AckedEvents != burstCount || st.TotalDropped() != 0 || st.ShutdownUnsent != 0 {
		t.Fatalf("sdk burst unexplained loss/drop: %+v", st)
	}

	// Poll Live and assert visibility < 2s.
	livePollStart := time.Now()
	livePollVals := url.Values{
		"csrf":            {csrf},
		"intent":          {"poll"},
		"client":          {liveClientID},
		"live_gen":        {"1"},
		"cursor_received": {liveCurRecv},
		"cursor_id":       {liveCurID},
		"as_of":           {liveAsOf},
		"severity":        {"1"},
		"source":          {"src_demo_worker"},
	}
	lpCode, _, lpBody := postForm(t, client, origin, "/investigate/live", livePollVals, true)
	liveVis := time.Since(livePollStart)
	t.Logf("live_visibility: status=%d poll_elapsed=%s since_burst_start=%s", lpCode, liveVis, time.Since(burstEmitStart))
	if lpCode != http.StatusOK {
		t.Fatalf("live poll failed: status=%d body=%s", lpCode, string(lpBody))
	}
	if !bytes.Contains(lpBody, []byte(positiveBurstMarker)) {
		t.Fatalf("live poll did not show newly ingested burst event")
	}
	if bytes.Contains(lpBody, []byte(canaryVal)) {
		t.Fatal("live HTML leaked canary")
	}
	if liveVis >= 2*time.Second {
		t.Fatalf("live poll visibility %s >= 2s", liveVis)
	}

	// Verify burst events in HTTP search + detail HTML AND zero canary leakage.
	searchNow := time.Now().UTC().Truncate(time.Second)
	burstFrom := searchNow.Add(-10 * time.Minute).Format(time.RFC3339Nano)
	burstTo := searchNow.Add(time.Minute).Format(time.RFC3339Nano)
	burstSearchVals := baseSearchForm(csrf, burstFrom, burstTo)
	burstSearchVals.Add("source", "src_demo_worker")
	burstSearchVals.Add("term", positiveBurstMarker)
	bsCode, _, bsBody := postForm(t, client, origin, "/investigate/search", burstSearchVals, false)
	if bsCode != http.StatusOK || !bytes.Contains(bsBody, []byte(positiveBurstMarker)) {
		t.Fatalf("burst search missing marker: status=%d body=%s", bsCode, string(bsBody))
	}
	if bytes.Contains(bsBody, []byte(canaryVal)) {
		t.Fatal("search HTML leaked canary")
	}

	// Find one burst event ingest ID and verify Detail HTML too.
	detailIDRe := regexp.MustCompile(`name="id" value="([0-9]+)"`)
	dm := detailIDRe.FindSubmatch(bsBody)
	if dm == nil {
		t.Fatal("could not find event id in burst search HTML")
	}
	detailVals := baseSearchForm(csrf, burstFrom, burstTo)
	detailVals.Add("source", "src_demo_worker")
	detailVals.Set("id", string(dm[1]))
	dCode, _, dBody := postForm(t, client, origin, "/investigate/detail", detailVals, false)
	if dCode != http.StatusOK || !bytes.Contains(dBody, []byte(positiveBurstMarker)) {
		t.Fatalf("detail check failed: status=%d body=%s", dCode, string(dBody))
	}
	if bytes.Contains(dBody, []byte(canaryVal)) {
		t.Fatal("detail HTML leaked canary")
	}

	// Verify 48h HTTP batch replay deduplication (same batch_id + payload -> identical receipt, no duplicate).
	replayBatchRaw, _ := json.Marshal(model.Batch{
		Version: model.NativeVersion,
		BatchID: "20000000-0000-4000-8000-000000000501",
		Events: []model.Event{{
			EventID:        "20000000-0000-4000-8000-000000000501",
			EventTime:      time.Now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
			SeverityNumber: 9,
			SeverityText:   "INFO",
			Message:        "http replay dedup sentinel",
			Attributes:     json.RawMessage(`{"dedup":true}`),
		}},
	})
	rec1 := postNativeOK(t, ts.Client(), origin, workerTok, replayBatchRaw)
	rec2 := postNativeOK(t, ts.Client(), origin, workerTok, replayBatchRaw)
	if !bytes.Equal(rec1, rec2) {
		t.Fatalf("http replay receipt differed:\n%s\n%s", rec1, rec2)
	}

	// 5. Five deterministic crash/replay cycles (before-commit, post-commit/pre-response,
	//    clean restart replay + conflict, midnight boundary, and 48h receipt expiry).
	runFiveCrashReplayCycles(t)

	// 6. Retention + checkpoint + online backup under active writes + isolated restore
	//    + exact sentinels + FTS rank=1 + cursor invalidation (HTTP 410) + canary absence.
	// Advance store clock to frozen + 2h so the 500 expiringPrefix rows (at frozen - 6d23h)
	// cross the 7d retention cutoff while the remaining 49,500+ rows and burst events stay retained.
	retClock := frozen.Add(2 * time.Hour)
	store.SetClock(func() time.Time { return retClock })
	store.SetAuthClock(func() time.Time { return retClock })

	retStart := time.Now()
	retRes, err := store.RetainOnce(ctx)
	retElapsed := time.Since(retStart)
	t.Logf("retention_step: deleted_logs=%d deleted_receipts=%d has_more=%v lag_s=%d alarm=%v elapsed=%s",
		retRes.DeletedLogs, retRes.DeletedReceipts, retRes.HasMoreLogs, retRes.LagSeconds, retRes.AlarmActive, retElapsed)
	if err != nil {
		t.Fatalf("retain once: %v", err)
	}
	if retRes.DeletedLogs != expiringPrefix || retRes.HasMoreLogs || retRes.AlarmActive || retRes.LagSeconds != 0 {
		t.Fatalf("unexpected retention result: %+v want deleted=%d", retRes, expiringPrefix)
	}

	// Idle checkpoint clears WAL cleanly <= 10s.
	cpStart := time.Now()
	cpRes, err := store.CheckpointOnce(ctx)
	cpElapsed := time.Since(cpStart)
	t.Logf("checkpoint_idle: ok=%v mode=%s busy=%v wal_before=%d wal_after=%d elapsed=%s",
		cpRes.OK, cpRes.Mode, cpRes.Busy, cpRes.WALBytesBefore, cpRes.WALBytesAfter, cpElapsed)
	if err != nil || !cpRes.OK || cpRes.Busy || cpElapsed > 10*time.Second {
		t.Fatalf("idle checkpoint failed: %+v err=%v elapsed=%s", cpRes, err, cpElapsed)
	}

	// Online backup under active concurrent writes.
	backupKey := make([]byte, 32)
	if _, err := rand.Read(backupKey); err != nil {
		t.Fatal(err)
	}
	stopWrites := make(chan struct{})
	var activeWrites atomic.Int64
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for i := 0; i < 12; i++ {
			select {
			case <-stopWrites:
				return
			default:
			}
			bID := fmt.Sprintf("21000000-0000-4000-8000-%012x", i+1)
			raw, _ := json.Marshal(model.Batch{
				Version: model.NativeVersion,
				BatchID: bID,
				Events: []model.Event{{
					EventID:        bID,
					EventTime:      retClock.Format(time.RFC3339Nano),
					SeverityNumber: 9,
					SeverityText:   "INFO",
					Message:        "active write during online backup",
					Attributes:     json.RawMessage(`{"during_backup":true}`),
				}},
			})
			if b, err := model.ValidateNative(raw); err == nil {
				if _, err := store.CommitNative(ctx, model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_orders"}, b, len(raw)); err == nil {
					activeWrites.Add(1)
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	bkStart := time.Now()
	man, err := store.OnlineBackup(ctx, sqlite.BackupConfig{
		DestDir:      backupDir,
		Key:          backupKey,
		PagesPerStep: 128,
		StepSleep:    2 * time.Millisecond,
		Timeout:      2 * time.Minute,
		BackupName:   "readiness-baseline",
	})
	bkElapsed := time.Since(bkStart)
	close(stopWrites)
	writerWG.Wait()
	if err != nil {
		t.Fatalf("online backup under active writes failed: %v", err)
	}
	t.Logf("online_backup: elapsed=%s active_writes=%d restarts=%d logs=%d receipts=%d watermark=%d sources=%d memberships=%d plain_bytes=%d cipher_bytes=%d",
		bkElapsed, activeWrites.Load(), man.Restarts, man.Sentinels.Logs, man.Sentinels.Receipts, man.Sentinels.Watermark,
		man.Sentinels.Sources, man.Sentinels.Memberships, man.PlaintextBytes, man.CiphertextBytes)
	if !man.Encrypted || man.Sentinels.Logs < baselineEvents-expiringPrefix+burstCount || man.Sentinels.Receipts < 1 || man.Sentinels.Memberships != 1 || man.Sentinels.Sources < 4 {
		t.Fatalf("unexpected backup sentinels: %+v", man.Sentinels)
	}
	if bkElapsed > 5*time.Minute {
		t.Fatalf("backup exceeded 5m target: %s", bkElapsed)
	}

	// Isolated restore + full sentinel, integrity, FTS rank=1, and cursor invalidation (410).
	manPath := filepath.Join(backupDir, man.ManifestFile)
	snapPath := filepath.Join(backupDir, man.SnapshotFile)
	rsStart := time.Now()
	rep, err := sqlite.RestoreFromBackup(ctx, sqlite.RestoreConfig{
		ManifestPath: manPath,
		TargetDir:    restoreDir,
		Key:          backupKey,
	})
	rsElapsed := time.Since(rsStart)
	if err != nil {
		t.Fatalf("isolated restore failed: %v", err)
	}
	t.Logf("isolated_restore: elapsed=%s integrity=%v fk=%v fts_rank1=%v old_epoch=%s new_epoch=%s logs=%d receipts=%d watermark=%d",
		rsElapsed, rep.IntegrityOK, rep.ForeignKeysOK, rep.FTSOK, rep.OldCursorEpoch, rep.NewCursorEpoch,
		rep.Sentinels.Logs, rep.Sentinels.Receipts, rep.Sentinels.Watermark)
	if !rep.IntegrityOK || !rep.ForeignKeysOK || !rep.FTSOK {
		t.Fatalf("restore integrity failed: %+v", rep)
	}
	if rep.Sentinels != man.Sentinels {
		t.Fatalf("restored sentinels mismatch: got %+v want %+v", rep.Sentinels, man.Sentinels)
	}
	if rep.OldCursorEpoch == rep.NewCursorEpoch {
		t.Fatalf("restore did not rotate cursor_epoch: %q", rep.NewCursorEpoch)
	}

	// Boot restored DB in a fresh server and prove old pre-backup cursor returns HTTP 410 Gone!
	restoredStore, err := sqlite.Open(rep.TargetDBPath)
	if err != nil {
		t.Fatalf("open restored store: %v", err)
	}
	defer restoredStore.Close()
	restoredStore.SetClock(func() time.Time { return frozen })
	restoredStore.SetAuthClock(func() time.Time { return frozen })

	var rSrv *Server
	rTS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rSrv.ServeHTTP(w, r)
	}))
	rOrigin := "http://" + rTS.Listener.Addr().String()
	rSrv, err = NewWithConfig(restoredStore, Config{
		Origin:     rOrigin,
		ReadToken:  readTok,
		WriteToken: writeTok,
	})
	if err != nil {
		t.Fatalf("new restored server: %v", err)
	}
	rTS.Start()
	defer rTS.Close()

	rClient, rCSRF := login(t, rTS, readTok)
	oldCursorVals := url.Values{
		"csrf":   {rCSRF},
		"cursor": {preBackupCursor},
	}
	cCode, cHdr, cBody := postForm(t, rClient, rOrigin, "/investigate/search", oldCursorVals, true)
	t.Logf("post_restore_old_cursor: status=%d notice=%q", cCode, cHdr.Get("X-Notice"))
	if cCode != http.StatusGone || cHdr.Get("X-Notice") != "cursor_expired" {
		t.Fatalf("expected 410 cursor_expired for pre-restore cursor, got status=%d notice=%q body=%s", cCode, cHdr.Get("X-Notice"), string(cBody))
	}

	// Verify canary secret absence across DB, WAL, SHM, restored DB, encrypted backup, and manifest!
	for _, p := range []string{
		dbPath,
		dbPath + "-wal",
		dbPath + "-shm",
		rep.TargetDBPath,
		snapPath,
		manPath,
	} {
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) && (strings.HasSuffix(p, "-wal") || strings.HasSuffix(p, "-shm")) {
				continue
			}
			t.Fatalf("read artifact %s: %v", p, err)
		}
		if bytes.Contains(data, []byte(canaryVal)) {
			t.Fatalf("canary leaked into %s", filepath.Base(p))
		}
	}
	// Positive confirmation that our burst marker actually made it into the restored DB!
	restoredDBBytes, err := os.ReadFile(rep.TargetDBPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(restoredDBBytes, []byte(positiveBurstMarker)) {
		t.Fatal("restored DB missing positive burst marker")
	}
}

func runFiveCrashReplayCycles(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	scope := model.Scope{WorkspaceID: "ws_demo_a", SourceID: "src_demo_api"}
	when := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	openCycleStore := func(path string, clk time.Time) *sqlite.Store {
		t.Helper()
		s, err := sqlite.Open(path)
		if err != nil {
			t.Fatalf("open cycle store: %v", err)
		}
		s.SetClock(func() time.Time { return clk })
		s.SetAuthClock(func() time.Time { return clk })
		s.SetDiskStatFunc(func(string) (sqlite.DiskStat, error) {
			return sqlite.DiskStat{FreeBytes: 50 << 30, TotalBytes: 100 << 30}, nil
		})
		return s
	}

	makeBatch := func(batchID string, evTime time.Time, msg string) (model.Batch, int) {
		raw, _ := json.Marshal(model.Batch{
			Version: model.NativeVersion,
			BatchID: batchID,
			Events: []model.Event{{
				EventID:        batchID,
				EventTime:      evTime.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
				SeverityNumber: 9,
				SeverityText:   "INFO",
				Message:        msg,
				Attributes:     json.RawMessage(`{"cycle":true}`),
			}},
		})
		b, err := model.ValidateNative(raw)
		if err != nil {
			t.Fatalf("validate cycle batch: %v", err)
		}
		return b, len(raw)
	}

	// Cycle 1: before-commit crash -> clean rollback, zero rows/receipts, then clean retry succeeds.
	{
		dir := filepath.Join(t.TempDir(), "c1")
		_ = os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "ledge.db")
		s := openCycleStore(p, when)
		s.ArmCommitFaultForTest(sqlite.FaultBeforeCommit)
		b, sz := makeBatch("30000000-0000-4000-8000-000000000001", when, "cycle1 before commit")
		if _, err := s.CommitNative(ctx, scope, b, sz); !errors.Is(err, sqlite.ErrKilled) {
			t.Fatalf("cycle 1 expected ErrKilled, got %v", err)
		}
		_ = s.Close()

		s = openCycleStore(p, when)
		wm, err := s.Watermark(ctx)
		if err != nil || wm != 0 {
			t.Fatalf("cycle 1 leaked watermark=%d err=%v", wm, err)
		}
		if _, err := s.VerifyFTSIntegrity(ctx); err != nil {
			t.Fatalf("cycle 1 fts integrity: %v", err)
		}
		if _, err := s.CommitNative(ctx, scope, b, sz); err != nil {
			t.Fatalf("cycle 1 retry commit failed: %v", err)
		}
		if wm2, _ := s.Watermark(ctx); wm2 != 1 {
			t.Fatalf("cycle 1 retry watermark=%d want 1", wm2)
		}
		_ = s.Close()
		t.Logf("crash_cycle_1=before_commit_rollback_and_retry_ok")
	}

	// Cycle 2: post-commit / pre-response crash -> committed row survives, replay returns identical receipt without duplicating.
	{
		dir := filepath.Join(t.TempDir(), "c2")
		_ = os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "ledge.db")
		s := openCycleStore(p, when)
		s.ArmCommitFaultForTest(sqlite.FaultAfterCommit)
		b, sz := makeBatch("30000000-0000-4000-8000-000000000002", when, "cycle2 post commit")
		if _, err := s.CommitNative(ctx, scope, b, sz); !errors.Is(err, sqlite.ErrKilled) {
			t.Fatalf("cycle 2 expected ErrKilled, got %v", err)
		}
		_ = s.Close()

		s = openCycleStore(p, when)
		wmBefore, _ := s.Watermark(ctx)
		res, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil {
			t.Fatalf("cycle 2 replay failed: %v", err)
		}
		rec, err := model.ParseNativeReceipt(res.Body)
		if err != nil || rec.Accepted != 1 || rec.BatchID != b.BatchID {
			t.Fatalf("cycle 2 unexpected receipt: %+v err=%v", rec, err)
		}
		wmAfter, _ := s.Watermark(ctx)
		if wmBefore != 1 || wmAfter != 1 {
			t.Fatalf("cycle 2 duplicated or lost row: wm %d -> %d", wmBefore, wmAfter)
		}
		if _, err := s.VerifyFTSIntegrity(ctx); err != nil {
			t.Fatalf("cycle 2 fts integrity: %v", err)
		}
		_ = s.Close()
		t.Logf("crash_cycle_2=post_commit_pre_response_idempotent_replay_ok")
	}

	// Cycle 3: clean restart + idempotent replay + conflict rejection on mutated payload.
	{
		dir := filepath.Join(t.TempDir(), "c3")
		_ = os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "ledge.db")
		s := openCycleStore(p, when)
		b, sz := makeBatch("30000000-0000-4000-8000-000000000003", when, "cycle3 replay")
		r1, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil {
			t.Fatalf("cycle 3 commit: %v", err)
		}
		_ = s.Close()

		s = openCycleStore(p, when)
		r2, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil || !bytes.Equal(r1.Body, r2.Body) {
			t.Fatalf("cycle 3 replay mismatch: err=%v", err)
		}
		bMut, szMut := makeBatch("30000000-0000-4000-8000-000000000003", when, "cycle3 mutated")
		if _, err := s.CommitNative(ctx, scope, bMut, szMut); !errors.Is(err, sqlite.ErrConflict) {
			t.Fatalf("cycle 3 mutated replay expected ErrConflict, got %v", err)
		}
		if wm, _ := s.Watermark(ctx); wm != 1 {
			t.Fatalf("cycle 3 watermark=%d want 1", wm)
		}
		_ = s.Close()
		t.Logf("crash_cycle_3=restart_replay_and_conflict_ok")
	}

	// Cycle 4: UTC midnight boundary crossing does not alter receipt identity.
	{
		dir := filepath.Join(t.TempDir(), "c4")
		_ = os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "ledge.db")
		night := time.Date(2026, 6, 15, 23, 30, 0, 0, time.UTC)
		s := openCycleStore(p, night)
		b, sz := makeBatch("30000000-0000-4000-8000-000000000004", night, "cycle4 midnight")
		r1, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil {
			t.Fatalf("cycle 4 commit: %v", err)
		}
		_ = s.Close()

		nextDay := night.Add(2 * time.Hour)
		s = openCycleStore(p, nextDay)
		r2, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil || !bytes.Equal(r1.Body, r2.Body) {
			t.Fatalf("cycle 4 midnight replay failed: err=%v", err)
		}
		if wm, _ := s.Watermark(ctx); wm != 1 {
			t.Fatalf("cycle 4 watermark=%d want 1", wm)
		}
		_ = s.Close()
		t.Logf("crash_cycle_4=midnight_boundary_receipt_stable_ok")
	}

	// Cycle 5: 48h receipt expiry explicitly ends deduplication guarantee.
	{
		dir := filepath.Join(t.TempDir(), "c5")
		_ = os.MkdirAll(dir, 0o700)
		p := filepath.Join(dir, "ledge.db")
		s := openCycleStore(p, when)
		b, sz := makeBatch("30000000-0000-4000-8000-000000000005", when, "cycle5 expiry")
		r1, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil {
			t.Fatalf("cycle 5 commit: %v", err)
		}
		_ = s.Close()

		after48h := when.Add(48*time.Hour + time.Minute)
		s = openCycleStore(p, after48h)
		r2, err := s.CommitNative(ctx, scope, b, sz)
		if err != nil {
			t.Fatalf("cycle 5 post-expiry commit failed: %v", err)
		}
		if bytes.Equal(r1.Body, r2.Body) {
			t.Fatal("cycle 5 expected fresh receipt after 48h expiry")
		}
		if wm, _ := s.Watermark(ctx); wm != 2 {
			t.Fatalf("cycle 5 watermark=%d want 2", wm)
		}
		if _, err := s.VerifyFTSIntegrity(ctx); err != nil {
			t.Fatalf("cycle 5 fts integrity: %v", err)
		}
		_ = s.Close()
		t.Logf("crash_cycle_5=receipt_expiry_after_48h_ok")
	}
}

func baseSearchForm(csrf, from, to string) url.Values {
	return url.Values{
		"csrf":       {csrf},
		"preset":     {"custom"},
		"from":       {from},
		"to":         {to},
		"severity":   {"1"},
		"generation": {"1"},
		"sequence":   {"1"},
	}
}

func postNativeOK(t *testing.T, client *http.Client, origin, token string, body []byte) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, origin+"/api/v1/batches", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("postNativeOK status=%d body=%s", resp.StatusCode, string(respBody))
	}
	return respBody
}

func durationPercentile(ds []time.Duration, pct float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), ds...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(math.Ceil(pct*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func maxDuration(ds []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range ds {
		if d > m {
			m = d
		}
	}
	return m
}
