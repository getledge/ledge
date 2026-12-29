package sqlite

import (
	"context"
	"fmt"
)

// Exported deterministic fault-injection constants reusing the Slice 04
// commit fault hook for end-to-end crash/replay readiness tests.
const (
	FaultBeforeCommit = faultBeforeCommit
	FaultAfterCommit  = faultAfterCommit
)

// ErrKilled is returned when a deterministic commit fault aborts a transaction
// before commit or simulates a post-commit/pre-response crash.
var ErrKilled = errKilled

// ArmCommitFaultForTest arms a single-shot deterministic commit fault
// (FaultBeforeCommit or FaultAfterCommit) for crash/replay testing.
func (s *Store) ArmCommitFaultForTest(fault int32) {
	s.fault.Store(fault)
}

// BaselineSeedRow describes one synthetic log row inserted during readiness
// baseline setup.
type BaselineSeedRow struct {
	WorkspaceID    string
	SourceID       string
	BatchID        string
	EventID        string
	EventTimeMicro int64
	ReceivedMicro  int64
	SeverityNumber int
	SeverityText   string
	Message        string
	AttributesJSON string
}

// SeedBaselineRows bulk-inserts synthetic baseline log rows inside a single
// bounded maintenance transaction, firing FTS5 insert triggers and advancing
// metadata.watermark and metadata.receipt_hi consistently.
func (s *Store) SeedBaselineRows(ctx context.Context, rows []BaselineSeedRow) (int64, error) {
	if len(rows) == 0 {
		return s.Watermark(ctx)
	}
	var lastID int64
	err := s.SubmitMaintenance(ctx, len(rows), func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()

		stmt, err := tx.PrepareContext(ctx, `INSERT INTO logs
			(workspace_id, source_id, batch_id, event_id, event_time, received_at, severity_number, severity_text, message, attributes)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		var maxRecv int64
		for i := range rows {
			r := &rows[i]
			res, err := stmt.ExecContext(ctx,
				r.WorkspaceID, r.SourceID, r.BatchID, r.EventID,
				r.EventTimeMicro, r.ReceivedMicro,
				r.SeverityNumber, r.SeverityText, r.Message, r.AttributesJSON,
			)
			if err != nil {
				return err
			}
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			lastID = id
			if r.ReceivedMicro > maxRecv {
				maxRecv = r.ReceivedMicro
			}
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE metadata SET value = ? WHERE key = 'watermark' AND CAST(value AS INTEGER) < ?`,
			fmt.Sprintf("%d", lastID), lastID,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE metadata SET value = ? WHERE key = 'receipt_hi' AND CAST(value AS INTEGER) < ?`,
			fmt.Sprintf("%d", maxRecv), maxRecv,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		return 0, err
	}
	s.noteWriteCommit()
	return lastID, nil
}
