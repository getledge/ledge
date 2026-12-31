package sqlite

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"time"

	"github.com/getledge/ledge/internal/model"
)

// CommitOTLP admits a validated logs-only OTLP batch onto the single writer
// and commits it atomically with synchronous=FULL. Unlike native batches, OTLP
// does not write a 48h dedup receipt and provides at-least-once semantics only
// (retries may produce duplicate rows).
func (s *Store) CommitOTLP(ctx context.Context, scope model.Scope, tokenHash string, events []model.Event, payloadBytes int) (int, error) {
	if scope.WorkspaceID == "" || scope.SourceID == "" || len(events) == 0 || len(events) > model.MaxNativeEvents {
		return 0, ErrStorage
	}
	if payloadBytes < 1 {
		payloadBytes = 1
	}
	if err := s.checkIngestAllowed(); err != nil {
		return 0, err
	}
	var accepted int
	var transitions []ErrorTransition
	err := s.submit(ctx, scope.WorkspaceID+"/"+scope.SourceID, payloadBytes, classIngest, func(ctx context.Context) error {
		var err error
		accepted, transitions, err = s.commitOTLPRetry(ctx, scope, tokenHash, events)
		return err
	})
	if err != nil {
		return 0, err
	}
	s.noteWriteCommit()
	s.emitErrorTransitions(transitions)
	return accepted, nil
}

func (s *Store) commitOTLPRetry(ctx context.Context, scope model.Scope, tokenHash string, events []model.Event) (int, []ErrorTransition, error) {
	var last error
	for attempt := 0; attempt < 8; attempt++ {
		if err := ctx.Err(); err != nil {
			if last != nil {
				return 0, nil, ErrBusy
			}
			return 0, nil, err
		}
		n, transitions, err := s.commitOTLPOnce(ctx, scope, tokenHash, events)
		if err == nil {
			return n, transitions, nil
		}
		if errors.Is(err, errKilled) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrDiskGuard) || errors.Is(err, ErrStoragePressure) || errors.Is(err, model.ErrValidation) {
			return 0, nil, err
		}
		if !isBusy(err) {
			return 0, nil, ErrStorage
		}
		last = err
		timer := time.NewTimer(time.Duration(5+mrand.IntN(20)) * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return 0, nil, ErrBusy
		}
	}
	return 0, nil, ErrBusy
}

func (s *Store) commitOTLPOnce(ctx context.Context, scope model.Scope, tokenHash string, events []model.Event) (int, []ErrorTransition, error) {
	wall := s.now().UTC().Truncate(time.Microsecond)
	for i := range events {
		if err := model.AdmitEventTime(events[i].EventTimeMicros, wall); err != nil {
			return 0, nil, err
		}
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()

	now, err := monotonicReceipt(ctx, tx, wall)
	if err != nil {
		return 0, nil, err
	}

	var sources int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sources WHERE workspace_id=? AND source_id=? AND revoked_at IS NULL`,
		scope.WorkspaceID, scope.SourceID,
	).Scan(&sources); err != nil {
		return 0, nil, err
	}
	if sources != 1 {
		if tokenHash != "" {
			return 0, nil, ErrUnauthorized
		}
		return 0, nil, ErrStorage
	}
	if tokenHash != "" {
		authNow := s.authNow().UTC().UnixMicro()
		var tokCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM source_tokens
			 WHERE workspace_id=? AND source_id=? AND token_hash=?
			   AND revoked_at IS NULL
			   AND (expires_at IS NULL OR expires_at > ?)`,
			scope.WorkspaceID, scope.SourceID, tokenHash, authNow,
		).Scan(&tokCount); err != nil {
			return 0, nil, err
		}
		if tokCount != 1 {
			return 0, nil, ErrUnauthorized
		}
	}

	batchID := otlpBatchTag()
	received := now.UnixMicro()
	var last int64
	var transitions []ErrorTransition
	for i := range events {
		e := &events[i]
		res, err := tx.ExecContext(ctx,
			`INSERT INTO logs (workspace_id, source_id, batch_id, event_id, event_time, received_at, severity_number, severity_text, message, attributes, trace_id, span_id)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scope.WorkspaceID, scope.SourceID, batchID, e.EventID, e.EventTimeMicros, received,
			e.SeverityNumber, e.SeverityText, e.Message, string(e.Attributes),
			nilIfEmpty(e.TraceID), nilIfEmpty(e.SpanID),
		)
		if err != nil {
			return 0, nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return 0, nil, err
		}
		tr, err := maybeTrackEventErrorTx(ctx, tx, scope, id, received, e)
		if err != nil {
			return 0, nil, err
		}
		if tr != nil {
			transitions = append(transitions, *tr)
		}
		last = id
	}
	if _, err := tx.ExecContext(ctx, `UPDATE metadata SET value=? WHERE key='watermark'`, fmt.Sprintf("%d", last)); err != nil {
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	return len(events), transitions, nil
}

func otlpBatchTag() string {
	var b [8]byte
	_, _ = crand.Read(b[:])
	return fmt.Sprintf("otlp:%x", b)
}
