package sdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DropReason categorizes why an event was not delivered.
type DropReason string

const (
	ReasonRedaction      DropReason = "redaction_failed"
	ReasonAttributeLimit DropReason = "attribute_limit"
	ReasonEventTooLarge  DropReason = "event_too_large"
	ReasonInvalidEvent   DropReason = "invalid_event"
	ReasonQueueFull      DropReason = "queue_full"
	ReasonQueueBytes     DropReason = "queue_bytes"
	ReasonClosed         DropReason = "closed"
	ReasonUnauthorized   DropReason = "unauthorized"
	ReasonRejected       DropReason = "rejected"
	ReasonInvalidReceipt DropReason = "invalid_receipt"
	ReasonRetryExhausted DropReason = "retry_exhausted"
	ReasonShutdown       DropReason = "shutdown_unsent"
)

// Diagnostic is a payload-free delivery notice.
type Diagnostic struct {
	Reason DropReason
	Events int
	Status int
}

// Stats holds point-in-time delivery counters.
type Stats struct {
	Handled         uint64
	Enqueued        uint64
	SentBatches     uint64
	AckedEvents     uint64
	Retries         uint64
	RejectedBatches uint64
	DroppedEvents   uint64
}

type wireEvent struct {
	EventID        string          `json:"event_id"`
	EventTime      string          `json:"event_time"`
	SeverityNumber int             `json:"severity_number"`
	SeverityText   string          `json:"severity_text"`
	Message        string          `json:"message"`
	Attributes     json.RawMessage `json:"attributes"`
	TraceID        string          `json:"trace_id,omitempty"`
	SpanID         string          `json:"span_id,omitempty"`
}

type queuedEvent struct {
	seq  uint64
	data []byte
	at   time.Time
}

type wireBatch struct {
	id       string
	payload  []byte
	firstSeq uint64
	count    int
}

// Client manages bounded asynchronous batch delivery to Ledge.
// A disabled (no-op) Client is safe to use without nil checks.
type Client struct {
	enabled  bool
	endpoint string
	token    string
	secrets  []string
	level    slog.Leveler
	baseAttr map[string]any
	onDiag   func(Diagnostic)
	inDiag   atomic.Bool

	client        *http.Client
	queueEvents   int
	queueBytes    int
	flushInterval time.Duration
	httpTimeout   time.Duration
	retryBudget   time.Duration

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
	inflight map[*wireBatch]struct{}
	closed   bool
	urgent   int
	authStop bool
	changed  chan struct{}

	closeOnce sync.Once

	handled         atomic.Uint64
	enqueued        atomic.Uint64
	sentBatches     atomic.Uint64
	ackedEvents     atomic.Uint64
	retries         atomic.Uint64
	rejectedBatches atomic.Uint64
	droppedEvents   atomic.Uint64
}

func noopClient() *Client {
	return &Client{enabled: false, level: slog.LevelInfo}
}

// Enabled reports whether this Client is actively shipping logs to Ledge.
func (c *Client) Enabled() bool {
	return c != nil && c.enabled
}

// New validates cfg and starts a background batch sender.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("ledge sdk: token is required")
	}
	if len(cfg.ExtraSecrets) > 32 {
		return nil, errors.New("ledge sdk: too many extra secrets")
	}
	for _, s := range cfg.ExtraSecrets {
		if len(s) > maxStringBytes {
			return nil, errors.New("ledge sdk: extra secret too long")
		}
	}
	endpoint, err := normalizeEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}

	qe := DefaultQueueEvents
	if cfg.QueueEvents < 0 || cfg.QueueEvents > DefaultQueueEvents {
		return nil, errors.New("ledge sdk: QueueEvents must be within default limit")
	}
	if cfg.QueueEvents > 0 {
		qe = cfg.QueueEvents
	}
	qb := DefaultQueueBytes
	if cfg.QueueBytes < 0 || cfg.QueueBytes > DefaultQueueBytes {
		return nil, errors.New("ledge sdk: QueueBytes must be within default limit")
	}
	if cfg.QueueBytes > 0 {
		qb = cfg.QueueBytes
	}

	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	httpTimeout := cfg.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = DefaultHTTPTimeout
	}
	retryBudget := cfg.RetryBudget
	if retryBudget <= 0 {
		retryBudget = DefaultRetryBudget
	}

	var level slog.Leveler = slog.LevelInfo
	if cfg.MinLevel != nil {
		level = cfg.MinLevel
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSConfig != nil {
		if cfg.TLSConfig.MaxVersion != 0 && cfg.TLSConfig.MaxVersion < tls.VersionTLS12 {
			return nil, errors.New("ledge sdk: TLS MaxVersion below TLS 1.2")
		}
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	secrets := make([]string, 0, len(cfg.ExtraSecrets)+1)
	secrets = append(secrets, cfg.Token)
	for _, s := range cfg.ExtraSecrets {
		if s != "" {
			secrets = append(secrets, s)
		}
	}

	baseAttr := map[string]any{}
	appMeta := map[string]any{}
	if svc := strings.TrimSpace(cfg.Service); svc != "" {
		appMeta["name"] = scrubString(svc, secrets)
	}
	if env := strings.TrimSpace(cfg.Environment); env != "" {
		appMeta["env"] = scrubString(env, secrets)
	}
	if len(appMeta) > 0 {
		baseAttr["app"] = appMeta
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		enabled:  true,
		endpoint: endpoint,
		token:    cfg.Token,
		secrets:  secrets,
		level:    level,
		baseAttr: baseAttr,
		onDiag:   cfg.OnDiagnostic,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConnsPerHost: MaxInFlight,
				TLSClientConfig:     tlsCfg,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queueEvents:   qe,
		queueBytes:    qb,
		flushInterval: flushInterval,
		httpTimeout:   httpTimeout,
		retryBudget:   retryBudget,
		life:          ctx,
		cancel:        cancel,
		wake:          make(chan struct{}, 1),
		done:          make(chan struct{}),
		changed:       make(chan struct{}),
		nextSeq:       1,
		inflight:      map[*wireBatch]struct{}{},
	}
	c.wg.Add(1)
	go c.dispatch()
	go func() {
		c.wg.Wait()
		close(c.done)
	}()
	return c, nil
}

// Stats returns a point-in-time snapshot of delivery counters.
func (c *Client) Stats() Stats {
	if !c.Enabled() {
		return Stats{}
	}
	return Stats{
		Handled:         c.handled.Load(),
		Enqueued:        c.enqueued.Load(),
		SentBatches:     c.sentBatches.Load(),
		AckedEvents:     c.ackedEvents.Load(),
		Retries:         c.retries.Load(),
		RejectedBatches: c.rejectedBatches.Load(),
		DroppedEvents:   c.droppedEvents.Load(),
	}
}

func (c *Client) enqueue(data []byte) (DropReason, bool) {
	now := time.Now()
	c.mu.Lock()
	switch {
	case c.closed:
		c.mu.Unlock()
		return ReasonClosed, false
	case c.authStop:
		c.mu.Unlock()
		return ReasonUnauthorized, false
	case len(c.q)-c.qHead >= c.queueEvents:
		c.mu.Unlock()
		return ReasonQueueFull, false
	case c.qBytes+len(data) > c.queueBytes:
		c.mu.Unlock()
		return ReasonQueueBytes, false
	}
	c.q = append(c.q, queuedEvent{seq: c.nextSeq, data: data, at: now})
	c.nextSeq++
	c.qBytes += len(data)
	c.enqueued.Add(1)
	c.mu.Unlock()
	c.poke()
	return "", true
}

func (c *Client) poke() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) drop(reason DropReason, n int, status int) {
	if n <= 0 {
		return
	}
	c.droppedEvents.Add(uint64(n))
	c.diag(Diagnostic{Reason: reason, Events: n, Status: status})
}

func (c *Client) diag(d Diagnostic) {
	if c.onDiag == nil {
		return
	}
	if !c.inDiag.CompareAndSwap(false, true) {
		return
	}
	defer c.inDiag.Store(false)
	defer func() { _ = recover() }()
	c.onDiag(d)
}

const envelopeOverhead = len(`{"version":1,"batch_id":"00000000-0000-4000-8000-000000000000","events":[]}`)

func (c *Client) dispatch() {
	defer c.wg.Done()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for {
		c.mu.Lock()
		if c.life.Err() != nil {
			n := c.dropQueueLocked()
			c.mu.Unlock()
			c.drop(ReasonShutdown, n, 0)
			return
		}
		if c.authStop {
			if n := c.dropQueueLocked(); n > 0 {
				c.mu.Unlock()
				c.drop(ReasonUnauthorized, n, 0)
				continue
			}
		}
		n := len(c.q) - c.qHead
		if c.closed && n == 0 {
			c.mu.Unlock()
			return
		}
		var wait time.Duration = -1
		if n > 0 && len(c.inflight) < MaxInFlight {
			age := time.Since(c.q[c.qHead].at)
			full := n >= MaxBatchEvents || c.qBytes+envelopeOverhead+n >= MaxBatchBytes
			if full || c.closed || c.urgent > 0 || age >= c.flushInterval {
				b := c.takeBatchLocked()
				c.inflight[b] = struct{}{}
				c.wg.Add(1)
				c.mu.Unlock()
				go c.deliver(b)
				continue
			}
			wait = c.flushInterval - age
		}
		c.mu.Unlock()

		var tc <-chan time.Time
		if wait >= 0 {
			timer.Reset(wait)
			tc = timer.C
		}
		select {
		case <-c.wake:
		case <-tc:
		case <-c.life.Done():
		}
		if tc != nil && !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

func (c *Client) takeBatchLocked() *wireBatch {
	b := &wireBatch{id: newUUIDv4()}
	var buf bytes.Buffer
	buf.WriteString(`{"version":1,"batch_id":"`)
	buf.WriteString(b.id)
	buf.WriteString(`","events":[`)
	size := envelopeOverhead
	for c.qHead < len(c.q) && b.count < MaxBatchEvents {
		e := c.q[c.qHead]
		add := len(e.data)
		if b.count > 0 {
			add++
		}
		if b.count > 0 && size+add > MaxBatchBytes {
			break
		}
		if b.count == 0 {
			b.firstSeq = e.seq
		} else {
			buf.WriteByte(',')
		}
		buf.Write(e.data)
		size += add
		b.count++
		c.qBytes -= len(e.data)
		c.q[c.qHead] = queuedEvent{}
		c.qHead++
	}
	buf.WriteString(`]}`)
	b.payload = buf.Bytes()
	c.compactLocked()
	return b
}

func (c *Client) compactLocked() {
	if c.qHead == len(c.q) {
		c.q = c.q[:0]
		c.qHead = 0
	} else if c.qHead > 1024 && c.qHead*2 > len(c.q) {
		c.q = append(c.q[:0], c.q[c.qHead:]...)
		c.qHead = 0
	}
}

func (c *Client) dropQueueLocked() int {
	n := len(c.q) - c.qHead
	for i := c.qHead; i < len(c.q); i++ {
		c.q[i] = queuedEvent{}
	}
	c.qHead = len(c.q)
	c.qBytes = 0
	c.compactLocked()
	if n > 0 {
		c.notifyLocked()
	}
	return n
}

func (c *Client) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

type sendOutcome int

const (
	outAck sendOutcome = iota
	outRetry
	outTerminal
	outUnauthorized
	outInvalidReceipt
)

func (c *Client) deliver(b *wireBatch) {
	defer c.wg.Done()
	deadline := time.Now().Add(c.retryBudget)
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			c.retries.Add(1)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.finishFailed(b, ReasonRetryExhausted, 0)
			return
		}
		timeout := c.httpTimeout
		if remaining < timeout {
			timeout = remaining
		}
		out, status, retryAfter := c.post(b, timeout)
		switch out {
		case outAck:
			c.mu.Lock()
			delete(c.inflight, b)
			c.sentBatches.Add(1)
			c.ackedEvents.Add(uint64(b.count))
			c.notifyLocked()
			c.mu.Unlock()
			c.poke()
			return
		case outTerminal:
			c.finishFailed(b, ReasonRejected, status)
			return
		case outInvalidReceipt:
			c.finishFailed(b, ReasonInvalidReceipt, status)
			return
		case outUnauthorized:
			c.mu.Lock()
			c.authStop = true
			c.mu.Unlock()
			c.finishFailed(b, ReasonUnauthorized, status)
			c.poke()
			return
		}
		if c.life.Err() != nil {
			c.finishFailed(b, ReasonShutdown, 0)
			return
		}
		delay := backoffDelay(attempt)
		if retryAfter >= 0 && retryAfter > MinBackoff {
			delay = retryAfter
		} else if retryAfter >= 0 {
			delay = MinBackoff
		}
		if time.Now().Add(delay).After(deadline) {
			c.finishFailed(b, ReasonRetryExhausted, status)
			return
		}
		if !sleepCtx(c.life, delay) {
			c.finishFailed(b, ReasonShutdown, 0)
			return
		}
	}
}

func (c *Client) finishFailed(b *wireBatch, reason DropReason, status int) {
	c.mu.Lock()
	delete(c.inflight, b)
	c.rejectedBatches.Add(1)
	c.notifyLocked()
	c.mu.Unlock()
	c.drop(reason, b.count, status)
	c.poke()
}

func (c *Client) post(b *wireBatch, timeout time.Duration) (sendOutcome, int, time.Duration) {
	ctx, cancel := context.WithTimeout(c.life, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(b.payload))
	if err != nil {
		return outTerminal, 0, -1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return outRetry, 0, -1
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	switch {
	case status == http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxReceiptBytes+1))
		if err != nil {
			return outRetry, status, -1
		}
		if validReceipt(body, b) {
			return outAck, status, -1
		}
		return outInvalidReceipt, status, -1
	case status == http.StatusTooManyRequests ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusGatewayTimeout:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outRetry, status, parseRetryAfter(resp.Header.Get("Retry-After"))
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outUnauthorized, status, -1
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReceiptBytes))
		return outTerminal, status, -1
	}
}

func validReceipt(body []byte, b *wireBatch) bool {
	if len(body) == 0 || len(body) > maxReceiptBytes {
		return false
	}
	var r struct {
		Version       int    `json:"version"`
		BatchID       string `json:"batch_id"`
		Accepted      int    `json:"accepted"`
		FirstIngestID string `json:"first_ingest_id"`
		LastIngestID  string `json:"last_ingest_id"`
		ReceivedAt    string `json:"received_at"`
		ReplayUntil   string `json:"replay_until"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return false
	}
	return r.Version == 1 &&
		r.BatchID == b.id &&
		r.Accepted == b.count &&
		r.FirstIngestID != "" &&
		r.LastIngestID != "" &&
		r.ReceivedAt != "" &&
		r.ReplayUntil != ""
}

func parseRetryAfter(v string) time.Duration {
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
		d := time.Until(t)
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

func backoffDelay(attempt int) time.Duration {
	base := MinBackoff
	for i := 1; i < attempt && base < MaxBackoff; i++ {
		base *= 2
	}
	if base > MaxBackoff {
		base = MaxBackoff
	}
	var b [8]byte
	jitter := 0.5
	if _, err := rand.Read(b[:]); err == nil {
		v := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48
		jitter = float64(v) / float64(uint64(1)<<56)
	}
	d := base/2 + time.Duration(jitter*float64(base/2))
	if d < MinBackoff {
		return MinBackoff
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Flush waits until all currently queued events have been sent or dropped, or ctx expires.
func (c *Client) Flush(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	c.mu.Lock()
	target := c.nextSeq - 1
	c.urgent++
	c.mu.Unlock()
	c.poke()
	defer func() {
		c.mu.Lock()
		c.urgent--
		c.mu.Unlock()
	}()
	for {
		c.mu.Lock()
		if c.lowestUnresolvedLocked() > target {
			c.mu.Unlock()
			return nil
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Client) lowestUnresolvedLocked() uint64 {
	low := c.nextSeq
	if c.qHead < len(c.q) && c.q[c.qHead].seq < low {
		low = c.q[c.qHead].seq
	}
	for b := range c.inflight {
		if b.firstSeq < low {
			low = b.firstSeq
		}
	}
	return low
}

// Shutdown stops accepting new events and drains pending batches until ctx expires.
// Safe to call multiple times or on a disabled/nil Client.
func (c *Client) Shutdown(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.notifyLocked()
		c.mu.Unlock()
		c.poke()
	})
	var retErr error
	select {
	case <-c.done:
	case <-ctx.Done():
		retErr = ctx.Err()
		c.cancel()
		<-c.done
	}
	c.cancel()
	c.client.CloseIdleConnections()
	return retErr
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("ledge sdk: cryptographic RNG failure")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
