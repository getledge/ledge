package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
)

const (
	// IndexLogsTime is the workspace+source event-time index used for surrounding-log queries.
	IndexLogsTime = "idx_logs_time"

	defaultSurroundingCount = 10
	maxSurroundingCount     = 25

	defaultHistogramBuckets = 24
	minHistogramBuckets     = 12
	maxHistogramBuckets     = 48
)

// SurroundingResult holds chronological surrounding events for an anchor event.
type SurroundingResult struct {
	Anchor model.Record   `json:"anchor"`
	Before []model.Record `json:"before"`
	After  []model.Record `json:"after"`
}

// HistogramBucket holds per-severity counts for one equal-width time slice.
type HistogramBucket struct {
	Start string `json:"start"`
	End   string `json:"end"`
	Trace int64  `json:"trace"`
	Debug int64  `json:"debug"`
	Info  int64  `json:"info"`
	Warn  int64  `json:"warn"`
	Error int64  `json:"error"`
	Fatal int64  `json:"fatal"`
	Total int64  `json:"total"`
}

// HistogramResult holds bounded time-bucketed severity counts for a query window.
// When Omitted is true, the 100k VM-step cap tripped and Buckets is empty.
type HistogramResult struct {
	Buckets []HistogramBucket `json:"buckets"`
	Omitted bool              `json:"omitted"`
}

func clampSurroundingCount(n int) int {
	if n < 0 {
		return defaultSurroundingCount
	}
	if n > maxSurroundingCount {
		return maxSurroundingCount
	}
	return n
}

func clampHistogramBuckets(n int) int {
	if n <= 0 {
		return defaultHistogramBuckets
	}
	if n < minHistogramBuckets {
		return minHistogramBuckets
	}
	if n > maxHistogramBuckets {
		return maxHistogramBuckets
	}
	return n
}

// Surrounding returns up to before preceding and after following events from the
// same (workspace_id, source_id) ordered chronologically around the anchor event.
func (s *Store) Surrounding(ctx context.Context, scope model.Scope, ingestID int64, before, after int) (SurroundingResult, error) {
	if scope.WorkspaceID == "" || ingestID <= 0 {
		return SurroundingResult{}, ErrNotFound
	}
	before = clampSurroundingCount(before)
	after = clampSurroundingCount(after)

	res := SurroundingResult{
		Before: []model.Record{},
		After:  []model.Record{},
	}

	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		wm, err := scanWatermark(ctx, conn)
		if err != nil {
			return err
		}
		cutoff := retentionCutoff(s.now())

		anchorSQL := `SELECT ingest_id, event_id, source_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id
			FROM logs
			WHERE workspace_id = ? AND ingest_id = ?`
		anchorArgs := []any{scope.WorkspaceID, ingestID}
		if scope.SourceID != "" {
			anchorSQL += ` AND source_id = ?`
			anchorArgs = append(anchorArgs, scope.SourceID)
		}

		var anchor model.Record
		var aIngestID, aEventTime, aReceivedAt int64
		var attrs []byte
		var traceID, spanID sql.NullString
		qErr := conn.QueryRowContext(ctx, anchorSQL, anchorArgs...).Scan(
			&aIngestID, &anchor.EventID, &anchor.SourceID, &aEventTime, &aReceivedAt,
			&anchor.SeverityNumber, &anchor.SeverityText, &anchor.Message, &attrs, &traceID, &spanID,
		)
		if errors.Is(qErr, sql.ErrNoRows) {
			return ErrNotFound
		}
		if qErr != nil {
			return qErr
		}
		if aReceivedAt < cutoff || aIngestID > wm {
			return ErrNotFound
		}

		anchor.IngestID = strconv.FormatInt(aIngestID, 10)
		anchor.EventTime = time.UnixMicro(aEventTime).UTC().Format(time.RFC3339Nano)
		anchor.ReceivedAt = time.UnixMicro(aReceivedAt).UTC().Format(time.RFC3339Nano)
		anchor.Attributes = append([]byte(nil), attrs...)
		if traceID.Valid {
			anchor.TraceID = traceID.String
		}
		if spanID.Valid {
			anchor.SpanID = spanID.String
		}

		totalBytes := rowBytes(anchor)
		if totalBytes > model.MaxResultBytes {
			return ErrTooBroad
		}
		res.Anchor = anchor

		budget.arm(stepLimit(ctx))

		if before > 0 {
			beforeSQL := `SELECT ingest_id, event_id, source_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id
				FROM logs INDEXED BY ` + IndexLogsTime + `
				WHERE workspace_id = ? AND source_id = ?
					AND (event_time, ingest_id) < (?, ?)
					AND received_at >= ? AND ingest_id <= ?
				ORDER BY event_time DESC, ingest_id DESC
				LIMIT ?`
			rows, err := conn.QueryContext(ctx, beforeSQL,
				scope.WorkspaceID, anchor.SourceID, aEventTime, aIngestID, cutoff, wm, before)
			if err != nil {
				return err
			}
			got, addedBytes, scanErr := scanBoundedRecords(rows, before, model.MaxResultBytes-totalBytes)
			if closeErr := rows.Close(); scanErr == nil {
				scanErr = closeErr
			}
			if scanErr != nil {
				return scanErr
			}
			totalBytes += addedBytes
			for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
				got[i], got[j] = got[j], got[i]
			}
			res.Before = got
		}

		if after > 0 {
			afterSQL := `SELECT ingest_id, event_id, source_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id
				FROM logs INDEXED BY ` + IndexLogsTime + `
				WHERE workspace_id = ? AND source_id = ?
					AND (event_time, ingest_id) > (?, ?)
					AND received_at >= ? AND ingest_id <= ?
				ORDER BY event_time ASC, ingest_id ASC
				LIMIT ?`
			rows, err := conn.QueryContext(ctx, afterSQL,
				scope.WorkspaceID, anchor.SourceID, aEventTime, aIngestID, cutoff, wm, after)
			if err != nil {
				return err
			}
			got, _, scanErr := scanBoundedRecords(rows, after, model.MaxResultBytes-totalBytes)
			if closeErr := rows.Close(); scanErr == nil {
				scanErr = closeErr
			}
			if scanErr != nil {
				return scanErr
			}
			res.After = got
		}
		return nil
	})
	if err != nil {
		return SurroundingResult{}, err
	}
	return res, nil
}

func scanBoundedRecords(rows *sql.Rows, limit, maxBytes int) ([]model.Record, int, error) {
	out := make([]model.Record, 0, limit)
	used := 0
	for rows.Next() {
		rec, _, _, n, err := scanRecord(rows)
		if err != nil {
			return nil, used, err
		}
		if len(out) >= limit || used+n > maxBytes {
			break
		}
		used += n
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, used, err
	}
	return out, used, nil
}

// Histogram aggregates matching event counts across [q.From, q.To) into equal-width
// time buckets across the 6 severity levels under the 100k VM-step cap. If the
// VM-step budget trips, it returns HistogramResult{Omitted: true}, nil honestly.
func (s *Store) Histogram(ctx context.Context, scope model.Scope, q model.Query, buckets int) (HistogramResult, error) {
	if scope.WorkspaceID == "" {
		return HistogramResult{}, ErrStorage
	}
	q, err := normalizeQuery(q)
	if err != nil {
		return HistogramResult{}, err
	}
	buckets = clampHistogramBuckets(buckets)

	fromT, err := time.Parse(time.RFC3339Nano, q.From)
	if err != nil {
		return HistogramResult{}, model.ErrValidation
	}
	toT, err := time.Parse(time.RFC3339Nano, q.To)
	if err != nil {
		return HistogramResult{}, model.ErrValidation
	}
	fromMicro := fromT.UTC().UnixMicro()
	toMicro := toT.UTC().UnixMicro()
	span := toMicro - fromMicro
	if span <= 0 {
		return HistogramResult{}, model.ErrValidation
	}

	out := make([]HistogramBucket, buckets)
	b64 := int64(buckets)
	for i := 0; i < buckets; i++ {
		startMicro := fromMicro + (span*int64(i)+b64-1)/b64
		endMicro := fromMicro + (span*int64(i+1)+b64-1)/b64
		if i == 0 {
			startMicro = fromMicro
		}
		if i == buckets-1 {
			endMicro = toMicro
		}
		out[i] = HistogramBucket{
			Start: time.UnixMicro(startMicro).UTC().Format(time.RFC3339Nano),
			End:   time.UnixMicro(endMicro).UTC().Format(time.RFC3339Nano),
		}
	}

	err = s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		wm, err := scanWatermark(ctx, conn)
		if err != nil {
			return err
		}
		cutoff := retentionCutoff(s.now())

		budget.arm(stepLimit(ctx))
		order := orderTime
		if len(q.Terms) > 0 && q.TraceID == "" {
			order = orderFTS
		}
		counts, err := readHistogramCounts(ctx, conn, scope.WorkspaceID, q, fromMicro, toMicro, span, buckets, wm, cutoff, order)
		if len(q.Terms) > 0 && q.TraceID == "" && budget.tripped() {
			budget.arm(stepLimit(ctx))
			counts, err = readHistogramCounts(ctx, conn, scope.WorkspaceID, q, fromMicro, toMicro, span, buckets, wm, cutoff, orderTime)
		}
		if err != nil {
			return err
		}
		for _, c := range counts {
			if c.bucket < 0 || c.bucket >= buckets {
				continue
			}
			b := &out[c.bucket]
			switch c.sevBin {
			case 0:
				b.Trace += c.count
			case 1:
				b.Debug += c.count
			case 2:
				b.Info += c.count
			case 3:
				b.Warn += c.count
			case 4:
				b.Error += c.count
			case 5:
				b.Fatal += c.count
			}
			b.Total += c.count
		}
		return nil
	})
	if errors.Is(err, ErrTooBroad) {
		return HistogramResult{Buckets: []HistogramBucket{}, Omitted: true}, nil
	}
	if err != nil {
		return HistogramResult{}, err
	}
	return HistogramResult{Buckets: out, Omitted: false}, nil
}

type histogramCount struct {
	bucket int
	sevBin int
	count  int64
}

func readHistogramCounts(ctx context.Context, conn *sql.Conn, workspace string, q model.Query, fromMicro, toMicro, span int64, buckets int, wm, cutoff int64, order joinOrder) ([]histogramCount, error) {
	sqlText, args, err := buildHistogramSQL(workspace, q, fromMicro, toMicro, span, buckets, wm, cutoff, order)
	if err != nil {
		return nil, err
	}
	rows, err := conn.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	var out []histogramCount
	for rows.Next() {
		var c histogramCount
		if err := rows.Scan(&c.bucket, &c.sevBin, &c.count); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	err = rows.Err()
	if closeErr := rows.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func buildHistogramSQL(workspace string, q model.Query, fromMicro, toMicro, span int64, buckets int, wm, cutoff int64, order joinOrder) (string, []any, error) {
	var b strings.Builder
	b.WriteString(`SELECT ((l.event_time - ?) * ?) / ? AS bucket_idx,
		CASE
			WHEN l.severity_number >= 21 THEN 5
			WHEN l.severity_number >= 17 THEN 4
			WHEN l.severity_number >= 13 THEN 3
			WHEN l.severity_number >= 9 THEN 2
			WHEN l.severity_number >= 5 THEN 1
			ELSE 0
		END AS sev_bin,
		COUNT(*)
		FROM `)
	logsTable := `logs l`
	if q.TraceID != "" && order == orderTime {
		logsTable = `logs l INDEXED BY ` + IndexLogsWSTrace
	}
	switch {
	case len(q.Terms) > 0 && order == orderFTS:
		b.WriteString(`logs_fts CROSS JOIN logs l ON logs_fts.rowid = l.ingest_id`)
	case len(q.Terms) > 0:
		b.WriteString(logsTable + ` CROSS JOIN logs_fts ON logs_fts.rowid = l.ingest_id`)
	default:
		b.WriteString(logsTable)
	}
	b.WriteString(` WHERE l.workspace_id = ?`)
	args := make([]any, 0, 20)
	args = append(args, fromMicro, int64(buckets), span, workspace)
	if q.TraceID != "" {
		b.WriteString(` AND l.trace_id = ? AND l.trace_id IS NOT NULL AND l.trace_id != ''`)
		args = append(args, q.TraceID)
	}
	if len(q.Sources) > 0 {
		b.WriteString(` AND l.source_id IN (`)
		for i, src := range q.Sources {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('?')
			args = append(args, src)
		}
		b.WriteByte(')')
	}
	if len(q.Terms) > 0 {
		b.WriteString(` AND logs_fts MATCH ?`)
		args = append(args, ftsMatchWithExcludes(q.Terms, q.ExcludeTerms))
	} else if len(q.ExcludeTerms) > 0 {
		b.WriteString(` AND NOT EXISTS (SELECT 1 FROM logs_fts WHERE logs_fts.rowid = l.ingest_id AND logs_fts MATCH ?)`)
		args = append(args, ftsMatchOr(q.ExcludeTerms))
	}
	b.WriteString(` AND l.event_time >= ? AND l.event_time < ? AND l.received_at >= ?`)
	args = append(args, fromMicro, toMicro, cutoff)
	appendSeverityClause(&b, &args, q.MinSeverity, q.Severities)
	b.WriteString(` AND l.ingest_id <= ?`)
	args = append(args, wm)
	for _, p := range q.Predicates {
		if err := appendPredicate(&b, &args, p); err != nil {
			return "", nil, err
		}
	}
	b.WriteString(` GROUP BY bucket_idx, sev_bin`)
	return b.String(), args, nil
}

func explainSurrounding(ctx context.Context, s *Store, workspace, source string, anchorTime, anchorID int64) (beforePlan, afterPlan string, err error) {
	cutoff := retentionCutoff(s.now())
	wm, err := s.Watermark(ctx)
	if err != nil {
		return "", "", err
	}
	beforeSQL := fmt.Sprintf(`EXPLAIN QUERY PLAN SELECT ingest_id FROM logs INDEXED BY %s
		WHERE workspace_id = ? AND source_id = ? AND (event_time, ingest_id) < (?, ?) AND received_at >= ? AND ingest_id <= ?
		ORDER BY event_time DESC, ingest_id DESC LIMIT 10`, IndexLogsTime)
	afterSQL := fmt.Sprintf(`EXPLAIN QUERY PLAN SELECT ingest_id FROM logs INDEXED BY %s
		WHERE workspace_id = ? AND source_id = ? AND (event_time, ingest_id) > (?, ?) AND received_at >= ? AND ingest_id <= ?
		ORDER BY event_time ASC, ingest_id ASC LIMIT 10`, IndexLogsTime)

	err = s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		readPlan := func(q string) (string, error) {
			rows, err := conn.QueryContext(ctx, q, workspace, source, anchorTime, anchorID, cutoff, wm)
			if err != nil {
				return "", err
			}
			defer rows.Close()
			var lines []string
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
					return "", err
				}
				lines = append(lines, detail)
			}
			return strings.Join(lines, "\n"), rows.Err()
		}
		var perr error
		beforePlan, perr = readPlan(beforeSQL)
		if perr != nil {
			return perr
		}
		afterPlan, perr = readPlan(afterSQL)
		return perr
	})
	return beforePlan, afterPlan, err
}
