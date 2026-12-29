package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxIncrementalVacuumPages = 256
	defaultFTSMergePages      = 64
)

// VacuumResult reports pages reclaimed during one bounded incremental_vacuum step.
type VacuumResult struct {
	RequestedPages int
	FreelistBefore int64
	FreelistAfter  int64
	PagesBefore    int64
	PagesAfter     int64
	ReclaimedPages int64
	Duration       time.Duration
}

// IntegrityReport summarizes SQLite, foreign key, and FTS5 external-content checks.
type IntegrityReport struct {
	IntegrityOK   bool
	ForeignKeysOK bool
	FTSOK         bool
	Details       []string
}

// FTSMergeResult reports one bounded FTS5 merge maintenance step.
type FTSMergeResult struct {
	PagesBudget int
	Duration    time.Duration
}

// IncrementalVacuumStep reclaims at most 256 freelist pages in a bounded writer
// maintenance slot without ever running a full live VACUUM.
func (s *Store) IncrementalVacuumStep(ctx context.Context, maxPages int) (VacuumResult, error) {
	if maxPages <= 0 || maxPages > maxIncrementalVacuumPages {
		maxPages = maxIncrementalVacuumPages
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}

	start := time.Now()
	res := VacuumResult{RequestedPages: maxPages}
	err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		if err := s.writer.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&res.FreelistBefore); err != nil {
			return err
		}
		if err := s.writer.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&res.PagesBefore); err != nil {
			return err
		}
		// PRAGMA incremental_vacuum(N) yields one step per freed page in SQLite,
		// so we must drain rows with QueryContext rather than a single-step ExecContext.
		rows, err := s.writer.QueryContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", maxPages))
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := s.writer.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&res.FreelistAfter); err != nil {
			return err
		}
		if err := s.writer.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&res.PagesAfter); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return VacuumResult{}, err
	}
	res.Duration = time.Since(start)
	if res.FreelistBefore > res.FreelistAfter {
		res.ReclaimedPages = res.FreelistBefore - res.FreelistAfter
		s.noteWriteCommit()
	}
	return res, nil
}

// VerifyFTSIntegrity runs PRAGMA integrity_check, PRAGMA foreign_key_check,
// and FTS5 external-content consistency verification (rank=1) inside a bounded
// maintenance slot.
func (s *Store) VerifyFTSIntegrity(ctx context.Context) (IntegrityReport, error) {
	var rep IntegrityReport
	err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		var checkErr error
		rep, checkErr = verifyDBIntegrity(ctx, s.writer)
		return checkErr
	})
	return rep, err
}

func verifyDBIntegrity(ctx context.Context, db *sql.DB) (IntegrityReport, error) {
	var rep IntegrityReport
	var issues []string

	// 1. PRAGMA integrity_check
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return rep, fmt.Errorf("integrity_check query: %w", err)
	}
	var icRows []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			return rep, fmt.Errorf("integrity_check scan: %w", err)
		}
		icRows = append(icRows, line)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return rep, fmt.Errorf("integrity_check rows: %w", err)
	}
	rows.Close()
	if len(icRows) == 1 && strings.EqualFold(icRows[0], "ok") {
		rep.IntegrityOK = true
	} else {
		for _, line := range icRows {
			issues = append(issues, "integrity_check: "+line)
		}
	}

	// 2. PRAGMA foreign_key_check
	fkRows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return rep, fmt.Errorf("foreign_key_check query: %w", err)
	}
	fkCount := 0
	for fkRows.Next() {
		var tbl, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := fkRows.Scan(&tbl, &rowid, &parent, &fkid); err != nil {
			fkRows.Close()
			return rep, fmt.Errorf("foreign_key_check scan: %w", err)
		}
		fkCount++
		issues = append(issues, fmt.Sprintf("foreign_key_check: table=%s parent=%s fkid=%d", tbl, parent, fkid))
	}
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		return rep, fmt.Errorf("foreign_key_check rows: %w", err)
	}
	fkRows.Close()
	rep.ForeignKeysOK = fkCount == 0

	// 3. FTS5 external-content consistency check (rank=1 compares index against content='logs')
	if _, err := db.ExecContext(ctx, `INSERT INTO logs_fts(logs_fts, rank) VALUES('integrity-check', 1)`); err != nil {
		issues = append(issues, fmt.Sprintf("fts_integrity_check: %v", err))
	} else {
		rep.FTSOK = true
	}

	rep.Details = issues
	if !rep.IntegrityOK || !rep.ForeignKeysOK || !rep.FTSOK {
		return rep, fmt.Errorf("%w: %s", ErrIntegrityFailed, strings.Join(issues, "; "))
	}
	return rep, nil
}

// ErrIntegrityFailed indicates PRAGMA integrity_check, foreign_key_check, or
// FTS5 external-content verification detected corruption or divergence.
var ErrIntegrityFailed = errors.New("integrity verification failed")

// FTSOptimizeStep performs a bounded FTS5 merge (64 pages) in maintenance only.
// It must never be called on interactive search/ingest request paths.
func (s *Store) FTSOptimizeStep(ctx context.Context) (FTSMergeResult, error) {
	start := time.Now()
	err := s.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		if _, err := s.writer.ExecContext(ctx, `INSERT INTO logs_fts(logs_fts, rank) VALUES('merge', 64)`); err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		return nil
	})
	if err != nil {
		return FTSMergeResult{}, err
	}
	s.noteWriteCommit()
	return FTSMergeResult{
		PagesBudget: defaultFTSMergePages,
		Duration:    time.Since(start),
	}, nil
}
