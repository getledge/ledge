package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
)

const (
	RoleReader   = "reader"
	RoleOperator = "operator"

	maxPendingOIDCStates = 256

	MaxSourcesPerWorkspace = 256
	MaxTokensPerSource     = 64
	tokenPruneGrace        = 24 * time.Hour
)

var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrSourceExists = errors.New("source already exists")
	ErrSourceLimit  = errors.New("source limit reached")
	ErrTokenLimit   = errors.New("source token limit reached")

	idRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Membership maps an external OIDC principal (issuer, subject) to a workspace
// and role. No public signup or implicit membership exists.
type Membership struct {
	Issuer      string
	Subject     string
	WorkspaceID string
	Role        string
	Active      bool
	CreatedAt   int64
}

// Session is an authenticated server-side session stored in SQLite.
type Session struct {
	SessionHash string
	WorkspaceID string
	Role        string
	Issuer      string
	Subject     string
	CSRF        string
	CreatedAt   int64
	ExpiresAt   int64
}

// SourceRecord describes a registered source in a workspace.
type SourceRecord struct {
	ID          string
	Service     string
	Environment string
	RevokedAt   *int64
}

// SourceToken describes metadata for a hashed write-only source token.
// Plaintext token material and hashes are never returned.
type SourceToken struct {
	TokenID     string
	WorkspaceID string
	SourceID    string
	Label       string
	CreatedAt   int64
	ExpiresAt   *int64
	RevokedAt   *int64
}

// StoreDiagnostics reports non-secret bounded operational state.
type StoreDiagnostics struct {
	WriterQueuedJobs            int     `json:"writer_queued_jobs"`
	WriterQueuedBytes           int     `json:"writer_queued_bytes"`
	ReadersInUse                int     `json:"readers_in_use"`
	ReadersOpen                 int     `json:"readers_open"`
	SQLiteVersion               string  `json:"sqlite_version"`
	FTS5Enabled                 bool    `json:"fts5_enabled"`
	RetentionLagSeconds         int64   `json:"retention_lag_seconds"`
	RetentionAlarm              bool    `json:"retention_alarm"`
	RetentionDeletedLogsTotal   int64   `json:"retention_deleted_logs_total"`
	RetentionDeletedReceiptsTot int64   `json:"retention_deleted_receipts_total"`
	WALSizeBytes                int64   `json:"wal_size_bytes"`
	WALBusy                     bool    `json:"wal_busy"`
	WALLogFrames                int64   `json:"wal_log_frames"`
	WALCheckpointedFrames       int64   `json:"wal_checkpointed_frames"`
	CheckpointLagSeconds        int64   `json:"checkpoint_lag_seconds"`
	LastCheckpointOK            bool    `json:"last_checkpoint_ok"`
	OldestActiveReaderAgeMs     int64   `json:"oldest_active_reader_age_ms"`
	ReaderPauseCount            int64   `json:"reader_pause_count"`
	FreelistPages               int64   `json:"freelist_pages"`
	PageCount                   int64   `json:"page_count"`
	PageSize                    int64   `json:"page_size"`
	DBSizeBytes                 int64   `json:"db_size_bytes"`
	FreeDiskBytes               int64   `json:"free_disk_bytes"`
	TotalDiskBytes              int64   `json:"total_disk_bytes"`
	FreeDiskPercent             float64 `json:"free_disk_percent"`
	DiskGuardActive             bool    `json:"disk_guard_active"`
	WALHardCapActive            bool    `json:"wal_hard_cap_active"`
	LastBackupOK                bool    `json:"last_backup_ok"`
	BackupAgeSeconds            int64   `json:"backup_age_seconds"`
	BackupAgeAlarm              bool    `json:"backup_age_alarm"`
	LastBackupRestarts          int     `json:"last_backup_restarts"`
}

func (s *Store) ensureAuthSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS memberships (
			issuer TEXT NOT NULL,
			subject TEXT NOT NULL,
			workspace_id TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('reader', 'operator')),
			active INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (issuer, subject)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_memberships_ws ON memberships(workspace_id, active)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			session_hash TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('reader', 'operator')),
			issuer TEXT NOT NULL,
			subject TEXT NOT NULL,
			csrf TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			revoked_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_ws ON sessions(workspace_id, revoked_at, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_sub ON sessions(issuer, subject)`,
		`CREATE TABLE IF NOT EXISTS oidc_states (
			state_hash TEXT PRIMARY KEY,
			nonce TEXT NOT NULL,
			verifier TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS source_tokens (
			token_id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL,
			source_id TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			label TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			expires_at INTEGER,
			revoked_at INTEGER,
			FOREIGN KEY (workspace_id, source_id) REFERENCES sources(workspace_id, source_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_source_tokens_ws_src ON source_tokens(workspace_id, source_id)`,
		createAPITokensTableSQL,
		createAPITokensIndexSQL,
		createOwnerAuthTablesSQL,
	}
	for _, stmt := range stmts {
		if _, err := s.writer.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	hasRevoked, err := hasColumn(ctx, s.writer, "sources", "revoked_at")
	if err != nil {
		return err
	}
	if !hasRevoked {
		if _, err := s.writer.ExecContext(ctx, `ALTER TABLE sources ADD COLUMN revoked_at INTEGER`); err != nil {
			return err
		}
	}
	hasStage, err := hasColumn(ctx, s.writer, "sessions", "stage")
	if err != nil {
		return err
	}
	if !hasStage {
		if _, err := s.writer.ExecContext(ctx, `ALTER TABLE sessions ADD COLUMN stage TEXT NOT NULL DEFAULT 'full'`); err != nil {
			return err
		}
	}
	return nil
}

func hasColumn(ctx context.Context, db *sql.DB, table, col string) (bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

func validRole(role string) bool {
	return role == RoleReader || role == RoleOperator
}

func validPrintableLabel(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// UpsertMembership registers or updates an explicit workspace membership.
func (s *Store) UpsertMembership(ctx context.Context, m Membership) error {
	if m.Issuer == "" || m.Subject == "" || !idRe.MatchString(m.WorkspaceID) || !validRole(m.Role) {
		return ErrStorage
	}
	active := 0
	if m.Active {
		active = 1
	}
	now := s.authNow().UTC().UnixMicro()
	if m.CreatedAt > 0 {
		now = m.CreatedAt
	}
	return s.SubmitMaintenance(ctx, len(m.Issuer)+len(m.Subject)+len(m.WorkspaceID), func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, `INSERT INTO memberships(issuer, subject, workspace_id, role, active, created_at)
			VALUES(?,?,?,?,?,?)
			ON CONFLICT(issuer, subject) DO UPDATE SET
				workspace_id = excluded.workspace_id,
				role = excluded.role,
				active = excluded.active`,
			m.Issuer, m.Subject, m.WorkspaceID, m.Role, active, now)
		if err != nil {
			return err
		}
		if active == 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE issuer = ? AND subject = ? AND revoked_at IS NULL`,
				s.authNow().UTC().UnixMicro(), m.Issuer, m.Subject); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// RevokeMembership disables a member in the specified workspace and revokes
// their active sessions atomically.
func (s *Store) RevokeMembership(ctx context.Context, workspaceID, issuer, subject string) error {
	if !idRe.MatchString(workspaceID) || issuer == "" || subject == "" {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, len(issuer)+len(subject), func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx, `UPDATE memberships SET active = 0 WHERE workspace_id = ? AND issuer = ? AND subject = ?`,
			workspaceID, issuer, subject)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE workspace_id = ? AND issuer = ? AND subject = ? AND revoked_at IS NULL`,
			now, workspaceID, issuer, subject); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// LookupMembership checks the explicit membership allowlist for an OIDC user.
func (s *Store) LookupMembership(ctx context.Context, issuer, subject string) (Membership, error) {
	if issuer == "" || subject == "" {
		return Membership{}, ErrForbidden
	}
	var m Membership
	var active int
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx,
			`SELECT issuer, subject, workspace_id, role, active, created_at
			 FROM memberships WHERE issuer = ? AND subject = ?`,
			issuer, subject,
		).Scan(&m.Issuer, &m.Subject, &m.WorkspaceID, &m.Role, &active, &m.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
		return err
	})
	if err != nil {
		return Membership{}, err
	}
	m.Active = active == 1
	if !m.Active {
		return Membership{}, ErrForbidden
	}
	return m, nil
}

// CreateSession persists a server-side session through the writer scheduler.
// If revokePrev is true, prior sessions for the same (issuer, subject) are
// atomically revoked.
func (s *Store) CreateSession(ctx context.Context, sess Session, revokePrev bool) error {
	if sess.SessionHash == "" || !idRe.MatchString(sess.WorkspaceID) || !validRole(sess.Role) || sess.CSRF == "" || sess.Issuer == "" || sess.Subject == "" {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	if sess.CreatedAt == 0 {
		sess.CreatedAt = now
	}
	return s.SubmitMaintenance(ctx, len(sess.SessionHash)+len(sess.CSRF)+len(sess.Subject), func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		if revokePrev {
			if _, err := tx.ExecContext(ctx,
				`UPDATE sessions SET revoked_at = ? WHERE issuer = ? AND subject = ? AND revoked_at IS NULL`,
				now, sess.Issuer, sess.Subject); err != nil {
				return err
			}
		}
		// Opportunistically prune expired sessions to keep table bounded.
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions(session_hash, workspace_id, role, issuer, subject, csrf, created_at, expires_at)
			 VALUES(?,?,?,?,?,?,?,?)`,
			sess.SessionHash, sess.WorkspaceID, sess.Role, sess.Issuer, sess.Subject, sess.CSRF, sess.CreatedAt, sess.ExpiresAt,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// GetSession looks up a live unrevoked session by its SHA-256 hash. For OIDC
// sessions (issuer != "local"), it re-verifies the membership is still active
// in the same query so membership revocation takes effect immediately.
func (s *Store) GetSession(ctx context.Context, sessionHash string) (Session, error) {
	if len(sessionHash) != 64 {
		return Session{}, ErrUnauthorized
	}
	now := s.authNow().UTC().UnixMicro()
	var sess Session
	var memActive sql.NullInt64
	var memWorkspace sql.NullString
	var memRole sql.NullString
	var ownerWorkspace sql.NullString
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx,
			`SELECT se.session_hash, se.workspace_id, se.role, se.issuer, se.subject, se.csrf, se.created_at, se.expires_at,
			        m.active, m.workspace_id, m.role, oa.workspace_id
			 FROM sessions se
			 LEFT JOIN memberships m ON m.issuer = se.issuer AND m.subject = se.subject
			 LEFT JOIN owner_accounts oa ON se.issuer = 'owner' AND oa.username = se.subject
			 WHERE se.session_hash = ? AND se.revoked_at IS NULL AND se.expires_at > ? AND se.stage = 'full'`,
			sessionHash, now,
		).Scan(&sess.SessionHash, &sess.WorkspaceID, &sess.Role, &sess.Issuer, &sess.Subject, &sess.CSRF, &sess.CreatedAt, &sess.ExpiresAt,
			&memActive, &memWorkspace, &memRole, &ownerWorkspace)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return err
	})
	if err != nil {
		return Session{}, err
	}
	if sess.Issuer == "owner" {
		if !ownerWorkspace.Valid || ownerWorkspace.String != sess.WorkspaceID {
			return Session{}, ErrUnauthorized
		}
	} else if sess.Issuer != "local" {
		if !memActive.Valid || memActive.Int64 != 1 || !memWorkspace.Valid || memWorkspace.String != sess.WorkspaceID {
			return Session{}, ErrUnauthorized
		}
		if memRole.Valid && validRole(memRole.String) {
			sess.Role = memRole.String
		}
	}
	return sess, nil
}

// RevokeSession marks a session revoked within its workspace scope.
func (s *Store) RevokeSession(ctx context.Context, workspaceID, sessionHash string) error {
	if !idRe.MatchString(workspaceID) || len(sessionHash) != 64 {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		_, err := s.writer.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ? WHERE workspace_id = ? AND session_hash = ? AND revoked_at IS NULL`,
			now, workspaceID, sessionHash)
		return err
	})
}

// SaveOIDCState stores a bounded single-use OIDC PKCE state entry via writer scheduler.
func (s *Store) SaveOIDCState(ctx context.Context, stateHash, nonce, verifier string, expiresAt int64) error {
	if len(stateHash) != 64 || nonce == "" || verifier == "" || expiresAt <= 0 {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, len(stateHash)+len(nonce)+len(verifier), func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_states WHERE expires_at <= ?`, now); err != nil {
			return err
		}
		var cnt int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_states`).Scan(&cnt); err != nil {
			return err
		}
		if cnt >= maxPendingOIDCStates {
			return ErrBusy
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO oidc_states(state_hash, nonce, verifier, expires_at) VALUES(?,?,?,?)`,
			stateHash, nonce, verifier, expiresAt,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// ConsumeOIDCState atomically fetches and deletes an unexpired OIDC state entry.
func (s *Store) ConsumeOIDCState(ctx context.Context, stateHash string) (string, string, error) {
	if len(stateHash) != 64 {
		return "", "", ErrUnauthorized
	}
	now := s.authNow().UTC().UnixMicro()
	var nonce, verifier string
	err := s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		var exp int64
		err = tx.QueryRowContext(ctx,
			`SELECT nonce, verifier, expires_at FROM oidc_states WHERE state_hash = ?`,
			stateHash,
		).Scan(&nonce, &verifier, &exp)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrUnauthorized
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_states WHERE state_hash = ?`, stateHash); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if exp <= now {
			return ErrUnauthorized
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return nonce, verifier, nil
}

// CreateSourceWithToken creates a source in workspaceID and mints its first
// write-only hashed token atomically.
func (s *Store) CreateSourceWithToken(ctx context.Context, workspaceID, sourceID, service, environment, tokenID, tokenHash, label string) error {
	if !idRe.MatchString(workspaceID) || !idRe.MatchString(sourceID) ||
		!validPrintableLabel(service, 64) || !validPrintableLabel(environment, 64) ||
		!idRe.MatchString(tokenID) || len(tokenHash) != 64 || len(label) > 64 {
		return ErrStorage
	}
	if label != "" && !validPrintableLabel(label, 64) {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, len(workspaceID)+len(sourceID)+len(service)+len(environment)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources WHERE workspace_id = ? AND source_id = ?`, workspaceID, sourceID).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return ErrSourceExists
		}
		var wsCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources WHERE workspace_id = ?`, workspaceID).Scan(&wsCount); err != nil {
			return err
		}
		if wsCount >= MaxSourcesPerWorkspace {
			return ErrSourceLimit
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sources(workspace_id, source_id, service, environment, revoked_at) VALUES(?,?,?,?,NULL)`,
			workspaceID, sourceID, service, environment,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO source_tokens(token_id, workspace_id, source_id, token_hash, label, created_at, expires_at, revoked_at)
			 VALUES(?,?,?,?,?,?,NULL,NULL)`,
			tokenID, workspaceID, sourceID, tokenHash, label, now,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// RotateSourceToken mints an overlapping write-only token for an existing
// unrevoked source inside workspaceID. If overlapExpiry is non-nil, existing
// active tokens for that source receive that expiry deadline (unless they
// already expire sooner).
func (s *Store) RotateSourceToken(ctx context.Context, workspaceID, sourceID, newTokenID, newTokenHash, label string, overlapExpiry *int64) error {
	if !idRe.MatchString(workspaceID) || !idRe.MatchString(sourceID) ||
		!idRe.MatchString(newTokenID) || len(newTokenHash) != 64 || len(label) > 64 {
		return ErrStorage
	}
	if label != "" && !validPrintableLabel(label, 64) {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		var exists int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sources WHERE workspace_id = ? AND source_id = ? AND revoked_at IS NULL`,
			workspaceID, sourceID,
		).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return ErrNotFound
		}
		// Opportunistically prune tokens revoked or expired more than 24h ago
		// before enforcing the per-source token cap.
		pruneBefore := now - int64(tokenPruneGrace/time.Microsecond)
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM source_tokens
			 WHERE workspace_id = ? AND source_id = ?
			   AND ((revoked_at IS NOT NULL AND revoked_at <= ?)
			     OR (expires_at IS NOT NULL AND expires_at <= ?))`,
			workspaceID, sourceID, pruneBefore, pruneBefore,
		); err != nil {
			return err
		}
		var tokCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM source_tokens WHERE workspace_id = ? AND source_id = ?`,
			workspaceID, sourceID,
		).Scan(&tokCount); err != nil {
			return err
		}
		if tokCount >= MaxTokensPerSource {
			return ErrTokenLimit
		}
		if overlapExpiry != nil {
			if _, err := tx.ExecContext(ctx,
				`UPDATE source_tokens
				 SET expires_at = CASE WHEN expires_at IS NULL OR expires_at > ? THEN ? ELSE expires_at END
				 WHERE workspace_id = ? AND source_id = ? AND revoked_at IS NULL`,
				*overlapExpiry, *overlapExpiry, workspaceID, sourceID,
			); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO source_tokens(token_id, workspace_id, source_id, token_hash, label, created_at, expires_at, revoked_at)
			 VALUES(?,?,?,?,?,?,NULL,NULL)`,
			newTokenID, workspaceID, sourceID, newTokenHash, label, now,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// RevokeSourceToken immediately revokes one token scoped to workspaceID.
func (s *Store) RevokeSourceToken(ctx context.Context, workspaceID, tokenID string) error {
	if !idRe.MatchString(workspaceID) || !idRe.MatchString(tokenID) {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		res, err := s.writer.ExecContext(ctx,
			`UPDATE source_tokens SET revoked_at = ? WHERE workspace_id = ? AND token_id = ? AND revoked_at IS NULL`,
			now, workspaceID, tokenID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// RevokeSource revokes a source and all of its tokens atomically within workspaceID.
func (s *Store) RevokeSource(ctx context.Context, workspaceID, sourceID string) error {
	if !idRe.MatchString(workspaceID) || !idRe.MatchString(sourceID) {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx,
			`UPDATE sources SET revoked_at = ? WHERE workspace_id = ? AND source_id = ? AND revoked_at IS NULL`,
			now, workspaceID, sourceID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE source_tokens SET revoked_at = ? WHERE workspace_id = ? AND source_id = ? AND revoked_at IS NULL`,
			now, workspaceID, sourceID); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// AuthenticateSourceToken resolves a SHA-256 hashed write-only source token to
// its exact bound (workspace_id, source_id).
func (s *Store) AuthenticateSourceToken(ctx context.Context, tokenHash string) (model.Scope, error) {
	if len(tokenHash) != 64 {
		return model.Scope{}, ErrUnauthorized
	}
	now := s.authNow().UTC().UnixMicro()
	var scope model.Scope
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx,
			`SELECT st.workspace_id, st.source_id
			 FROM source_tokens st
			 JOIN sources s ON s.workspace_id = st.workspace_id AND s.source_id = st.source_id
			 WHERE st.token_hash = ?
			   AND st.revoked_at IS NULL
			   AND (st.expires_at IS NULL OR st.expires_at > ?)
			   AND s.revoked_at IS NULL`,
			tokenHash, now,
		).Scan(&scope.WorkspaceID, &scope.SourceID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return err
	})
	if err != nil {
		return model.Scope{}, err
	}
	return scope, nil
}

// ListWorkspaceSources lists all sources in workspaceID including revocation status.
func (s *Store) ListWorkspaceSources(ctx context.Context, workspaceID string) ([]SourceRecord, error) {
	if !idRe.MatchString(workspaceID) {
		return nil, ErrStorage
	}
	var out []SourceRecord
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		rows, err := conn.QueryContext(ctx,
			`SELECT source_id, service, environment, revoked_at FROM sources WHERE workspace_id = ? ORDER BY source_id`,
			workspaceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r SourceRecord
			var rev sql.NullInt64
			if err := rows.Scan(&r.ID, &r.Service, &r.Environment, &rev); err != nil {
				return err
			}
			if rev.Valid {
				v := rev.Int64
				r.RevokedAt = &v
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListSourceTokens returns non-secret token metadata scoped to workspaceID.
func (s *Store) ListSourceTokens(ctx context.Context, workspaceID string) ([]SourceToken, error) {
	if !idRe.MatchString(workspaceID) {
		return nil, ErrStorage
	}
	var out []SourceToken
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		rows, err := conn.QueryContext(ctx,
			`SELECT token_id, workspace_id, source_id, label, created_at, expires_at, revoked_at
			 FROM source_tokens WHERE workspace_id = ? ORDER BY created_at DESC, token_id ASC`,
			workspaceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tok SourceToken
			var exp, rev sql.NullInt64
			if err := rows.Scan(&tok.TokenID, &tok.WorkspaceID, &tok.SourceID, &tok.Label, &tok.CreatedAt, &exp, &rev); err != nil {
				return err
			}
			if exp.Valid {
				v := exp.Int64
				tok.ExpiresAt = &v
			}
			if rev.Valid {
				v := rev.Int64
				tok.RevokedAt = &v
			}
			out = append(out, tok)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Diagnostics returns bounded non-secret store operational counters.
func (s *Store) Diagnostics(ctx context.Context) (StoreDiagnostics, error) {
	var d StoreDiagnostics
	if s.sched != nil {
		d.WriterQueuedJobs, d.WriterQueuedBytes = s.sched.stats()
	}
	if s.reader != nil {
		st := s.reader.Stats()
		d.ReadersInUse = st.InUse
		d.ReadersOpen = st.OpenConnections
	}
	if s.readers != nil {
		d.OldestActiveReaderAgeMs = s.readers.oldestAgeMs(time.Now())
	}
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		if err := conn.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&d.SQLiteVersion); err != nil {
			return err
		}
		var fts5 int
		if err := conn.QueryRowContext(ctx, `SELECT sqlite_compileoption_used('ENABLE_FTS5')`).Scan(&fts5); err != nil {
			return err
		}
		d.FTS5Enabled = fts5 == 1
		if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&d.FreelistPages); err != nil {
			return err
		}
		if err := conn.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&d.PageCount); err != nil {
			return err
		}
		if err := conn.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&d.PageSize); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return StoreDiagnostics{}, err
	}
	d.DBSizeBytes = fileSizeBytes(s.dbPath)
	if s.retention != nil {
		s.retention.mu.Lock()
		d.RetentionLagSeconds = s.retention.lagSeconds
		d.RetentionAlarm = s.retention.alarmActive
		d.RetentionDeletedLogsTotal = s.retention.totalDeletedLogs
		d.RetentionDeletedReceiptsTot = s.retention.totalDeletedReceipts
		s.retention.mu.Unlock()
	}
	if s.ckpt != nil {
		walBytes, disk, freePct, diskGuard, walHard := s.evaluateDiskAndWAL()
		d.WALSizeBytes = walBytes
		d.FreeDiskBytes = disk.FreeBytes
		d.TotalDiskBytes = disk.TotalBytes
		d.FreeDiskPercent = freePct
		d.DiskGuardActive = diskGuard
		d.WALHardCapActive = walHard
		d.CheckpointLagSeconds = int64(s.checkpointLagDuration() / time.Second)
		s.ckpt.mu.Lock()
		d.WALBusy = s.ckpt.walBusy
		d.WALLogFrames = s.ckpt.walLogFrames
		d.WALCheckpointedFrames = s.ckpt.walCheckpointedFrames
		d.LastCheckpointOK = s.ckpt.lastCheckpointOK
		d.ReaderPauseCount = s.ckpt.readerPauseCount
		s.ckpt.mu.Unlock()
	}
	d.LastBackupOK, d.BackupAgeSeconds, d.BackupAgeAlarm, d.LastBackupRestarts = s.backupDiagnostics()
	return d, nil
}

// AuthNow returns the wall clock used for session, OIDC state, and source-token expiry.
func (s *Store) AuthNow() time.Time {
	return s.authNow()
}

func (s *Store) authNow() time.Time {
	fn, _ := s.authClock.Load().(func() time.Time)
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// SetAuthClock overrides the auth/session/token expiry clock for deterministic tests.
func (s *Store) SetAuthClock(now func() time.Time) {
	if now == nil {
		s.authClock.Store(func() time.Time { return time.Now() })
		return
	}
	s.authClock.Store(now)
}

// IsValidIdentifier checks the server-issued workspace/source/token ID grammar.
func IsValidIdentifier(s string) bool {
	return idRe.MatchString(s)
}

// SanitizeLabel checks printable ASCII bounds for service/environment/label.
func SanitizeLabel(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, validPrintableLabel(s, 64)
}
