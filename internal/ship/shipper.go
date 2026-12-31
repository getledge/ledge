package ship

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getledge/ledge/internal/model"
)

// envelopeBytes is the fixed JSON overhead of {"version":1,"batch_id":"<uuidv4>","events":[...]}.
const envelopeBytes = len(`{"version":1,"batch_id":"00000000-0000-4000-8000-000000000000","events":[]}`)

// clock is injectable for deterministic retry/backoff tests.
type clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
	Jitter() float64
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (realClock) Jitter() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	v := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48
	return float64(v) / float64(uint64(1)<<56)
}

// Stats holds payload-free operational counters for the shipper.
type Stats struct {
	LinesRead       uint64            `json:"lines_read"`
	Filtered        uint64            `json:"filtered"`
	Enqueued        uint64            `json:"enqueued"`
	QueuedEvents    int               `json:"queued_events"`
	QueuedBytes     int               `json:"queued_bytes"`
	InFlightBatches int               `json:"inflight_batches"`
	InFlightEvents  int               `json:"inflight_events"`
	SentBatches     uint64            `json:"sent_batches"`
	AckedEvents     uint64            `json:"acked_events"`
	Retries         uint64            `json:"retries"`
	RejectedBatches uint64            `json:"rejected_batches"`
	CursorCommits   uint64            `json:"cursor_commits"`
	CursorErrors    uint64            `json:"cursor_errors"`
	Unauthorized    bool              `json:"unauthorized"`
	Dropped         map[string]uint64 `json:"dropped,omitempty"`
}

// TotalDropped sums all dropped event counts across reasons.
func (s Stats) TotalDropped() uint64 {
	var total uint64
	for _, n := range s.Dropped {
		total += n
	}
	return total
}

type queuedEvent struct {
	seq    uint64
	data   []byte
	sev    int
	cursor string
	at     time.Time
}

type shipBatch struct {
	id         string
	payload    []byte // immutable across retries
	seqs       []uint64
	sevs       []int
	lastCursor string
}

// Shipper batches, retries, and delivers NATIVE-V1 log events to Ledge with
// optional atomic cursor checkpointing.
type Shipper struct {
	client          *http.Client
	endpoint        string
	token           string
	secrets         []string
	cursorFile      string
	minSeverity     int
	queueEvents     int
	queueBytes      int
	maxInFlight     int
	flushInterval   time.Duration
	reqTimeout      time.Duration
	retryBudget     time.Duration
	shutdownTimeout time.Duration
	onCursorError   func(error)
	clk             clock

	life   context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	wake   chan struct{}
	done   chan struct{}

	mu       sync.Mutex
	q        []queuedEvent
	qHead    int
	qBytes   int
	nextSeq  uint64
	inflight map[*shipBatch]struct{}
	closed   bool
	authStop bool
	changed  chan struct{}

	closeOnce sync.Once

	linesRead       atomic.Uint64
	filtered        atomic.Uint64
	enqueued        atomic.Uint64
	sentBatches     atomic.Uint64
	ackedEvents     atomic.Uint64
	retries         atomic.Uint64
	rejectedBatches atomic.Uint64
	cursorCommits   atomic.Uint64
	cursorErrors    atomic.Uint64
	dropped         [numReasons]atomic.Uint64
}

// New validates cfg and starts a background Shipper.
func New(cfg Config) (*Shipper, error) {
	endpoint, err := ValidateIngestURL(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("ingest token required")
	}
	if strings.ContainsAny(cfg.Token, "\r\n\x00") {
		return nil, errors.New("ingest token contains invalid control characters")
	}
	if len(cfg.ExtraSecrets) > MaxExtraSecrets {
		return nil, errors.New("too many --extra-secret values")
	}
	for _, s := range cfg.ExtraSecrets {
		if len(s) > MaxSecretBytes {
			return nil, errors.New("--extra-secret exceeds maximum length")
		}
	}

	qe := DefaultQueueEvents
	if cfg.QueueEvents > 0 {
		if cfg.QueueEvents > DefaultQueueEvents {
			return nil, errors.New("queue event limit cannot exceed default")
		}
		qe = cfg.QueueEvents
	}
	qb := DefaultQueueBytes
	if cfg.QueueBytes > 0 {
		if cfg.QueueBytes > DefaultQueueBytes {
			return nil, errors.New("queue byte limit cannot exceed default")
		}
		qb = cfg.QueueBytes
	}

	flushInterval := cfg.FlushInterval
	if flushInterval == 0 {
		flushInterval = DefaultFlushInterval
	}
	if flushInterval < MinFlushInterval || flushInterval > MaxFlushInterval {
		return nil, errors.New("--flush-interval must be between 50ms and 30s")
	}

	reqTimeout := cfg.RequestTimeout
	if reqTimeout == 0 {
		reqTimeout = DefaultRequestTimeout
	}
	if reqTimeout <= 0 || reqTimeout > MaxRequestTimeout {
		return nil, errors.New("--timeout must be between 1ms and 60s")
	}

	retryBudget := cfg.RetryBudget
	if retryBudget == 0 {
		retryBudget = DefaultRetryBudget
	}
	if retryBudget <= 0 || retryBudget > MaxRetryBudget {
		return nil, errors.New("--retry-budget must be positive and <= 10m")
	}

	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout == 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}

	minSev := cfg.MinSeverity
	if minSev == 0 {
		minSev = 9
	}

	tlsCfg, err := buildTLSConfig(cfg.CACertPath, cfg.TLSConfig)
	if err != nil {
		return nil, err
	}

	maxInFlight := MaxInFlightDefault
	if cfg.CursorFile != "" {
		maxInFlight = MaxInFlightWithCursor
	}

	secrets := make([]string, 0, len(cfg.ExtraSecrets)+1)
	secrets = append(secrets, cfg.Token)
	for _, s := range cfg.ExtraSecrets {
		if s != "" {
			secrets = append(secrets, s)
		}
	}

	clk := cfg.clk
	if clk == nil {
		clk = realClock{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	sh := &Shipper{
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConnsPerHost: maxInFlight,
				TLSClientConfig:     tlsCfg,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		endpoint:        endpoint,
		token:           cfg.Token,
		secrets:         secrets,
		cursorFile:      cfg.CursorFile,
		minSeverity:     minSev,
		queueEvents:     qe,
		queueBytes:      qb,
		maxInFlight:     maxInFlight,
		flushInterval:   flushInterval,
		reqTimeout:      reqTimeout,
		retryBudget:     retryBudget,
		shutdownTimeout: shutdownTimeout,
		onCursorError:   cfg.OnCursorError,
		clk:             clk,
		life:            ctx,
		cancel:          cancel,
		wake:            make(chan struct{}, 1),
		done:            make(chan struct{}),
		changed:         make(chan struct{}),
		nextSeq:         1,
		inflight:        make(map[*shipBatch]struct{}),
	}

	sh.wg.Add(1)
	go sh.dispatch()
	go func() {
		sh.wg.Wait()
		close(sh.done)
	}()

	return sh, nil
}

// ParseOptions returns the shipper's configured parsing/redaction options.
func (s *Shipper) ParseOptions() ParseOptions {
	return ParseOptions{
		MinSeverity: s.minSeverity,
		Secrets:     s.secrets,
		Now:         func() time.Time { return s.clk.Now().UTC() },
	}
}

// RecordDrop increments the drop counter for a pre-enqueue drop reason.
func (s *Shipper) RecordDrop(r DropReason) {
	if r >= 0 && r < numReasons {
		s.dropped[r].Add(1)
	}
}

// RecordFiltered increments the counter for events below --min-level.
func (s *Shipper) RecordFiltered() {
	s.filtered.Add(1)
}

// RecordLineRead increments the counter for input lines read.
func (s *Shipper) RecordLineRead() {
	s.linesRead.Add(1)
}

// Unauthorized reports whether the shipper stopped due to HTTP 401/403.
func (s *Shipper) Unauthorized() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authStop
}

// Enqueue attempts to append ev to the bounded queue without blocking.
// If the queue is full, closed, or stopped on auth error, it records the drop
// and returns (reason, false).
func (s *Shipper) Enqueue(ev ParsedEvent) (DropReason, bool) {
	now := s.clk.Now()
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		s.dropped[ReasonShutdown].Add(1)
		return ReasonShutdown, false
	case s.authStop:
		s.mu.Unlock()
		s.dropped[ReasonUnauthorized].Add(1)
		return ReasonUnauthorized, false
	case len(s.q)-s.qHead >= s.queueEvents:
		s.mu.Unlock()
		s.dropped[ReasonQueueFull].Add(1)
		return ReasonQueueFull, false
	case s.qBytes+len(ev.Data) > s.queueBytes:
		s.mu.Unlock()
		s.dropped[ReasonQueueBytes].Add(1)
		return ReasonQueueBytes, false
	}
	s.q = append(s.q, queuedEvent{
		seq:    s.nextSeq,
		data:   ev.Data,
		sev:    ev.SeverityIndex,
		cursor: ev.Cursor,
		at:     now,
	})
	s.nextSeq++
	s.qBytes += len(ev.Data)
	s.enqueued.Add(1)
	s.mu.Unlock()
	s.poke()
	return 0, true
}

// EnqueueWait appends ev to the bounded queue, waiting for space when full
// until ctx is cancelled, the shipper closes, or HTTP 401/403 stops delivery.
// This preserves strict queue bounds while applying safe backpressure on stdin
// and journald streams.
func (s *Shipper) EnqueueWait(ctx context.Context, ev ParsedEvent) (DropReason, bool) {
	if len(ev.Data) > s.queueBytes {
		s.dropped[ReasonQueueBytes].Add(1)
		return ReasonQueueBytes, false
	}
	for {
		now := s.clk.Now()
		s.mu.Lock()
		switch {
		case s.closed:
			s.mu.Unlock()
			s.dropped[ReasonShutdown].Add(1)
			return ReasonShutdown, false
		case s.authStop:
			s.mu.Unlock()
			s.dropped[ReasonUnauthorized].Add(1)
			return ReasonUnauthorized, false
		case len(s.q)-s.qHead < s.queueEvents && s.qBytes+len(ev.Data) <= s.queueBytes:
			s.q = append(s.q, queuedEvent{
				seq:    s.nextSeq,
				data:   ev.Data,
				sev:    ev.SeverityIndex,
				cursor: ev.Cursor,
				at:     now,
			})
			s.nextSeq++
			s.qBytes += len(ev.Data)
			s.enqueued.Add(1)
			s.mu.Unlock()
			s.poke()
			return 0, true
		}
		ch := s.changed
		s.mu.Unlock()
		s.poke()
		select {
		case <-ch:
		case <-ctx.Done():
			s.dropped[ReasonShutdown].Add(1)
			return ReasonShutdown, false
		case <-s.life.Done():
			s.dropped[ReasonShutdown].Add(1)
			return ReasonShutdown, false
		}
	}
}

// Stats returns a consistent point-in-time snapshot of payload-free counters.
func (s *Shipper) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{
		LinesRead:       s.linesRead.Load(),
		Filtered:        s.filtered.Load(),
		Enqueued:        s.enqueued.Load(),
		QueuedEvents:    len(s.q) - s.qHead,
		QueuedBytes:     s.qBytes,
		InFlightBatches: len(s.inflight),
		SentBatches:     s.sentBatches.Load(),
		AckedEvents:     s.ackedEvents.Load(),
		Retries:         s.retries.Load(),
		RejectedBatches: s.rejectedBatches.Load(),
		CursorCommits:   s.cursorCommits.Load(),
		CursorErrors:    s.cursorErrors.Load(),
		Unauthorized:    s.authStop,
	}
	for b := range s.inflight {
		st.InFlightEvents += len(b.sevs)
	}
	for r := DropReason(0); r < numReasons; r++ {
		if n := s.dropped[r].Load(); n > 0 {
			if st.Dropped == nil {
				st.Dropped = make(map[string]uint64)
			}
			st.Dropped[r.String()] = n
		}
	}
	return st
}

// Close stops acceptance, drains queued and in-flight batches until ctx expires,
// and persists the final acknowledged cursor before returning.
func (s *Shipper) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.notifyLocked()
		s.mu.Unlock()
		s.poke()
	})
	var expireErr error
	select {
	case <-s.done:
	case <-ctx.Done():
		expireErr = ctx.Err()
		s.cancel()
		<-s.done
	}
	s.cancel()
	s.client.CloseIdleConnections()
	return expireErr
}

func (s *Shipper) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Shipper) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Shipper) dispatch() {
	defer s.wg.Done()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()

	for {
		s.mu.Lock()
		if s.life.Err() != nil {
			s.dropQueueLocked(ReasonShutdown)
			s.mu.Unlock()
			return
		}
		if s.authStop {
			s.dropQueueLocked(ReasonUnauthorized)
			if s.closed {
				s.mu.Unlock()
				return
			}
		}
		n := len(s.q) - s.qHead
		if s.closed && n == 0 {
			s.mu.Unlock()
			return
		}
		var wait time.Duration = -1
		if n > 0 && !s.authStop && len(s.inflight) < s.maxInFlight {
			age := s.clk.Now().Sub(s.q[s.qHead].at)
			full := n >= MaxBatchEvents || s.qBytes+envelopeBytes+n >= MaxBatchBytes
			if full || s.closed || age >= s.flushInterval {
				b := s.takeBatchLocked()
				s.inflight[b] = struct{}{}
				s.wg.Add(1)
				s.notifyLocked()
				s.mu.Unlock()
				go s.deliver(b)
				continue
			}
			wait = s.flushInterval - age
			if wait < 0 {
				wait = 0
			}
		}
		s.mu.Unlock()

		var tc <-chan time.Time
		if wait >= 0 {
			timer.Reset(wait)
			tc = timer.C
		}
		select {
		case <-s.wake:
		case <-tc:
		case <-s.life.Done():
		}
		if tc != nil && !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

func (s *Shipper) takeBatchLocked() *shipBatch {
	b := &shipBatch{id: newUUIDv4()}
	var buf bytes.Buffer
	buf.WriteString(`{"version":1,"batch_id":"`)
	buf.WriteString(b.id)
	buf.WriteString(`","events":[`)
	size := envelopeBytes
	for s.qHead < len(s.q) && len(b.seqs) < MaxBatchEvents {
		e := s.q[s.qHead]
		add := len(e.data)
		if len(b.seqs) > 0 {
			add++ // comma
		}
		if len(b.seqs) > 0 && size+add > MaxBatchBytes {
			break
		}
		if len(b.seqs) > 0 {
			buf.WriteByte(',')
		}
		buf.Write(e.data)
		size += add
		b.seqs = append(b.seqs, e.seq)
		b.sevs = append(b.sevs, e.sev)
		if e.cursor != "" {
			b.lastCursor = e.cursor
		}
		s.qBytes -= len(e.data)
		s.q[s.qHead] = queuedEvent{}
		s.qHead++
	}
	buf.WriteString(`]}`)
	b.payload = buf.Bytes()
	s.compactLocked()
	return b
}

func (s *Shipper) compactLocked() {
	if s.qHead == len(s.q) {
		s.q = s.q[:0]
		s.qHead = 0
	} else if s.qHead > 1024 && s.qHead*2 > len(s.q) {
		s.q = append(s.q[:0], s.q[s.qHead:]...)
		s.qHead = 0
	}
}

func (s *Shipper) dropQueueLocked(r DropReason) int {
	n := len(s.q) - s.qHead
	if n == 0 {
		return 0
	}
	for i := s.qHead; i < len(s.q); i++ {
		s.q[i] = queuedEvent{}
	}
	s.qHead = len(s.q)
	s.qBytes = 0
	s.compactLocked()
	s.dropped[r].Add(uint64(n))
	s.notifyLocked()
	return n
}

type sendOutcome int

const (
	outAck sendOutcome = iota
	outRetry
	outTerminal
	outUnauthorized
	outInvalidReceipt
)

func (s *Shipper) deliver(b *shipBatch) {
	defer s.wg.Done()
	start := s.clk.Now()
	deadline := start.Add(s.retryBudget)

	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			s.retries.Add(1)
		}
		remaining := deadline.Sub(s.clk.Now())
		if remaining <= 0 {
			s.finishDrop(b, ReasonRetryExhausted)
			return
		}
		timeout := min(s.reqTimeout, remaining)
		out, retryAfter := s.post(b, timeout)
		switch out {
		case outAck:
			// Commit cursor atomically BEFORE marking the batch acked so Close
			// never returns before the persisted cursor is durable on disk.
			if s.cursorFile != "" && b.lastCursor != "" {
				if err := WriteCursorAtomic(s.cursorFile, b.lastCursor); err != nil {
					s.cursorErrors.Add(1)
					if s.onCursorError != nil {
						s.onCursorError(err)
					}
				} else {
					s.cursorCommits.Add(1)
				}
			}
			s.finishAck(b)
			return
		case outTerminal:
			s.finishDrop(b, ReasonRejected)
			return
		case outInvalidReceipt:
			s.finishDrop(b, ReasonInvalidReceipt)
			return
		case outUnauthorized:
			s.mu.Lock()
			s.authStop = true
			s.mu.Unlock()
			s.finishDrop(b, ReasonUnauthorized)
			return
		}

		if s.life.Err() != nil {
			s.finishDrop(b, ReasonShutdown)
			return
		}

		delay := backoffDelay(attempt, s.clk.Jitter())
		if retryAfter >= 0 {
			delay = max(retryAfter, MinBackoff)
		}
		if s.clk.Now().Add(delay).After(deadline) {
			s.finishDrop(b, ReasonRetryExhausted)
			return
		}
		if err := s.clk.Sleep(s.life, delay); err != nil {
			s.finishDrop(b, ReasonShutdown)
			return
		}
	}
}

func backoffDelay(attempt int, jitter float64) time.Duration {
	base := MinBackoff
	for i := 1; i < attempt && base < MaxBackoff; i++ {
		base *= 2
	}
	base = min(base, MaxBackoff)
	d := base/2 + time.Duration(jitter*float64(base/2))
	return max(d, MinBackoff)
}

func (s *Shipper) finishAck(b *shipBatch) {
	s.mu.Lock()
	delete(s.inflight, b)
	s.sentBatches.Add(1)
	s.ackedEvents.Add(uint64(len(b.seqs)))
	s.notifyLocked()
	s.mu.Unlock()
	s.poke()
}

func (s *Shipper) finishDrop(b *shipBatch, r DropReason) {
	s.mu.Lock()
	delete(s.inflight, b)
	s.rejectedBatches.Add(1)
	s.dropped[r].Add(uint64(len(b.sevs)))
	s.notifyLocked()
	s.mu.Unlock()
	s.poke()
}

func (s *Shipper) post(b *shipBatch, timeout time.Duration) (sendOutcome, time.Duration) {
	ctx, cancel := context.WithTimeout(s.life, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(b.payload))
	if err != nil {
		return outTerminal, -1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("User-Agent", "ledge-ship/1")

	resp, err := s.client.Do(req)
	if err != nil {
		return outRetry, -1
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxReceiptBytes+1))
		if err != nil {
			// Commit outcome is uncertain; retry identical batch_id.
			return outRetry, -1
		}
		if validateReceipt(body, b.id, len(b.seqs)) {
			return outAck, -1
		}
		return outInvalidReceipt, -1

	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outRetry, parseRetryAfter(resp.Header.Get("Retry-After"), s.clk.Now())

	case http.StatusUnauthorized, http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outUnauthorized, -1

	default:
		// 3xx redirects (never followed), 400/404/409/413/415/422/501 etc. are terminal.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outTerminal, -1
	}
}

func validateReceipt(body []byte, wantBatchID string, wantAccepted int) bool {
	if len(body) > maxReceiptBytes {
		return false
	}
	rec, err := model.ParseNativeReceipt(body)
	if err != nil {
		return false
	}
	return rec.Version == model.NativeVersion && rec.BatchID == wantBatchID && rec.Accepted == wantAccepted
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return -1
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n > maxRetryAfterSeconds {
			return -1
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0
		}
		if d > maxRetryAfterSeconds*time.Second {
			return -1
		}
		return d
	}
	return -1
}
