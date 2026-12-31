package sqlite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/getledge/ledge/internal/model"
)

const (
	// APIScopeRead grants workspace-scoped read access to logs, sources, and saved views.
	APIScopeRead = "read"
	// APIScopeOperatorRead grants APIScopeRead plus bounded non-secret operator diagnostics.
	APIScopeOperatorRead = "operator_read"

	maxAPITokensPerWorkspace = 64

	apiTokenPrefix   = "ledge_ro_"
	apiTokenHexBytes = 32
	apiTokenTotalLen = len(apiTokenPrefix) + apiTokenHexBytes*2
)

const createAPITokensTableSQL = `CREATE TABLE IF NOT EXISTS api_tokens (
	token_id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL,
	name TEXT NOT NULL,
	scope TEXT NOT NULL CHECK(scope IN ('read', 'operator_read')),
	token_hash TEXT NOT NULL UNIQUE,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER,
	revoked_at INTEGER,
	last_used_at INTEGER
)`

const createAPITokensIndexSQL = `CREATE INDEX IF NOT EXISTS idx_api_tokens_ws ON api_tokens(workspace_id, revoked_at, created_at)`

// ErrAPITokenLimit is returned when a workspace already has maxAPITokensPerWorkspace active API tokens.
var ErrAPITokenLimit = errors.New("api token limit reached")

// APIToken describes non-secret metadata for a workspace-scoped read-only API token.
// Plaintext token material and hashes are never returned.
type APIToken struct {
	TokenID     string `json:"token_id"`
	WorkspaceID string `json:"workspace_id"`
	Name        string `json:"name"`
	Scope       string `json:"scope"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   int64  `json:"created_at"`
	ExpiresAt   *int64 `json:"expires_at,omitempty"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	LastUsedAt  *int64 `json:"last_used_at,omitempty"`
}

// APITokenPrincipal is the authenticated identity resolved from a read-only API token.
type APITokenPrincipal struct {
	TokenID     string
	WorkspaceID string
	Name        string
	Scope       string
}

func validAPIScope(scope string) bool {
	return scope == APIScopeRead || scope == APIScopeOperatorRead
}

func hashAPIToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

func isValidAPITokenFormat(plaintext string) bool {
	if len(plaintext) != apiTokenTotalLen || !strings.HasPrefix(plaintext, apiTokenPrefix) {
		return false
	}
	suffix := plaintext[len(apiTokenPrefix):]
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func generateAPITokenMaterial() (tokenID, plaintext, tokenHash string, err error) {
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", "", err
	}
	rawBytes := make([]byte, apiTokenHexBytes)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", "", "", err
	}
	tokenID = "atok_" + hex.EncodeToString(idBytes)
	plaintext = apiTokenPrefix + hex.EncodeToString(rawBytes)
	tokenHash = hashAPIToken(plaintext)
	return tokenID, plaintext, tokenHash, nil
}

// CreateAPIToken mints a workspace-scoped read-only API token, storing only its
// SHA-256 hash. Plaintext is returned once to the caller and never persisted.
func (s *Store) CreateAPIToken(ctx context.Context, workspaceID, name, scope, createdBy string, ttl time.Duration) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	createdBy = strings.TrimSpace(createdBy)
	if !idRe.MatchString(workspaceID) || !validPrintableLabel(name, 64) || !validAPIScope(scope) || !validPrintableLabel(createdBy, 128) || ttl < 0 {
		return APIToken{}, "", model.ErrValidation
	}

	tokenID, plaintext, tokenHash, err := generateAPITokenMaterial()
	if err != nil {
		return APIToken{}, "", ErrStorage
	}

	nowTime := s.authNow().UTC()
	now := nowTime.UnixMicro()
	var expiresAt *int64
	var expiresArg any
	if ttl > 0 {
		exp := nowTime.Add(ttl).UnixMicro()
		expiresAt = &exp
		expiresArg = exp
	}

	err = s.SubmitMaintenance(ctx, len(workspaceID)+len(name)+len(createdBy)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var activeCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM api_tokens
			 WHERE workspace_id = ?
			   AND revoked_at IS NULL
			   AND (expires_at IS NULL OR expires_at > ?)`,
			workspaceID, now,
		).Scan(&activeCount); err != nil {
			return err
		}
		if activeCount >= maxAPITokensPerWorkspace {
			return ErrAPITokenLimit
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO api_tokens(token_id, workspace_id, name, scope, token_hash, created_by, created_at, expires_at, revoked_at, last_used_at)
			 VALUES(?,?,?,?,?,?,?,?,NULL,NULL)`,
			tokenID, workspaceID, name, scope, tokenHash, createdBy, now, expiresArg,
		); err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		return APIToken{}, "", err
	}

	return APIToken{
		TokenID:     tokenID,
		WorkspaceID: workspaceID,
		Name:        name,
		Scope:       scope,
		CreatedBy:   createdBy,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
	}, plaintext, nil
}

// ListAPITokens returns non-secret metadata for all API tokens in workspaceID.
func (s *Store) ListAPITokens(ctx context.Context, workspaceID string) ([]APIToken, error) {
	if !idRe.MatchString(workspaceID) {
		return nil, ErrStorage
	}
	var out []APIToken
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		rows, err := conn.QueryContext(ctx,
			`SELECT token_id, workspace_id, name, scope, created_by, created_at, expires_at, revoked_at, last_used_at
			 FROM api_tokens
			 WHERE workspace_id = ?
			 ORDER BY created_at DESC, token_id ASC`,
			workspaceID,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tok APIToken
			var exp, rev, lastUsed sql.NullInt64
			if err := rows.Scan(
				&tok.TokenID, &tok.WorkspaceID, &tok.Name, &tok.Scope,
				&tok.CreatedBy, &tok.CreatedAt, &exp, &rev, &lastUsed,
			); err != nil {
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
			if lastUsed.Valid {
				v := lastUsed.Int64
				tok.LastUsedAt = &v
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

// RevokeAPIToken immediately revokes one API token scoped to workspaceID.
func (s *Store) RevokeAPIToken(ctx context.Context, workspaceID, tokenID string) error {
	if !idRe.MatchString(workspaceID) || !idRe.MatchString(tokenID) {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		res, err := s.writer.ExecContext(ctx,
			`UPDATE api_tokens SET revoked_at = ? WHERE workspace_id = ? AND token_id = ? AND revoked_at IS NULL`,
			now, workspaceID, tokenID,
		)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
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

// AuthenticateAPIToken validates a plaintext read-only API token via the reader pool.
// Missing, malformed, unknown, revoked, or expired tokens return ErrUnauthorized.
// Transient storage and timeout errors are propagated intact so callers can return 503.
func (s *Store) AuthenticateAPIToken(ctx context.Context, plaintext string) (APITokenPrincipal, error) {
	if !isValidAPITokenFormat(plaintext) {
		return APITokenPrincipal{}, ErrUnauthorized
	}
	tokenHash := hashAPIToken(plaintext)
	now := s.authNow().UTC().UnixMicro()
	var principal APITokenPrincipal
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx,
			`SELECT token_id, workspace_id, name, scope
			 FROM api_tokens
			 WHERE token_hash = ?
			   AND revoked_at IS NULL
			   AND (expires_at IS NULL OR expires_at > ?)`,
			tokenHash, now,
		).Scan(&principal.TokenID, &principal.WorkspaceID, &principal.Name, &principal.Scope)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		return err
	})
	if err != nil {
		return APITokenPrincipal{}, err
	}
	if !validAPIScope(principal.Scope) || !idRe.MatchString(principal.WorkspaceID) {
		return APITokenPrincipal{}, ErrUnauthorized
	}
	return principal, nil
}

// HeadlessTail returns up to limit recent retained records matching filter in
// ascending ingest_id order along with the committed watermark. A tripped reader
// VM-step budget sets gap=true instead of silently returning truncated rows.
func (s *Store) HeadlessTail(ctx context.Context, scope model.Scope, filter LiveFilter, limit int) ([]model.Record, int64, bool, error) {
	if scope.WorkspaceID == "" || limit < 1 || limit > liveMatchLimit {
		return nil, 0, false, ErrStorage
	}
	var matches []model.Record
	var wm int64
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		var err error
		wm, err = scanWatermark(ctx, conn)
		if err != nil {
			return err
		}
		if wm == 0 {
			return nil
		}
		cutoff := retentionCutoff(s.now())
		scanLimit := limit
		if filter.active() {
			scanLimit = liveScanLimit
		}
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx,
			`SELECT `+liveRowCols+`
			 FROM logs
			 WHERE workspace_id = ? AND ingest_id <= ? AND received_at >= ?
			 ORDER BY ingest_id DESC
			 LIMIT ?`,
			scope.WorkspaceID, wm, cutoff, scanLimit,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		total := 0
		for rows.Next() {
			rec, _, _, n, err := scanRecord(rows)
			if err != nil {
				return err
			}
			if !liveMatch(rec, filter) {
				continue
			}
			if total+n > model.MaxResultBytes {
				if len(matches) == 0 {
					return ErrTooBroad
				}
				break
			}
			total += n
			matches = append(matches, rec)
			if len(matches) == limit {
				break
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return rows.Close()
	})
	var berr *BudgetError
	if errors.As(err, &berr) {
		return nil, wm, true, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	// Reverse DESC scan into chronological ascending ingest_id order.
	for i, j := 0, len(matches)-1; i < j; i, j = i+1, j-1 {
		matches[i], matches[j] = matches[j], matches[i]
	}
	return matches, wm, false, nil
}

// HeadlessPoll scans retained committed records strictly after afterID in
// ascending ingest_id order, applying filter and bounded scan/catch-up caps.
// Returns matching rows, the highest examined ingest_id watermark, and whether
// a catch-up or VM-step gap occurred.
func (s *Store) HeadlessPoll(ctx context.Context, scope model.Scope, afterID int64, filter LiveFilter, limit int) ([]model.Record, int64, bool, error) {
	if scope.WorkspaceID == "" || afterID < 0 || limit < 1 || limit > liveMatchLimit {
		return nil, 0, false, ErrStorage
	}
	var matches []model.Record
	var wm int64
	var examined int64
	var gap bool
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, budget *progressBudget) error {
		var err error
		wm, err = scanWatermark(ctx, conn)
		if err != nil {
			return err
		}
		examined = wm
		if afterID >= wm {
			return nil
		}
		cutoff := retentionCutoff(s.now())

		budget.arm(stepLimit(ctx))
		var ahead int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM (
				SELECT 1 FROM logs
				WHERE workspace_id = ? AND ingest_id > ? AND ingest_id <= ? AND received_at >= ?
				ORDER BY ingest_id ASC
				LIMIT ?
			)`,
			scope.WorkspaceID, afterID, wm, cutoff, liveCatchupMax+1,
		).Scan(&ahead); err != nil {
			return err
		}
		if ahead > liveCatchupMax {
			gap = true
			return nil
		}

		scanLimit := limit
		if filter.active() {
			scanLimit = liveScanLimit
		}
		budget.arm(stepLimit(ctx))
		rows, err := conn.QueryContext(ctx,
			`SELECT `+liveRowCols+`
			 FROM logs
			 WHERE workspace_id = ? AND ingest_id > ? AND ingest_id <= ? AND received_at >= ?
			 ORDER BY ingest_id ASC
			 LIMIT ?`,
			scope.WorkspaceID, afterID, wm, cutoff, scanLimit+1,
		)
		if err != nil {
			return err
		}
		defer rows.Close()

		scanned := 0
		total := 0
		more := false
		lastID := afterID
		for rows.Next() {
			if scanned == scanLimit {
				more = true
				break
			}
			rec, _, id, n, err := scanRecord(rows)
			if err != nil {
				return err
			}
			if liveMatch(rec, filter) {
				if total+n > model.MaxResultBytes {
					if len(matches) == 0 {
						return ErrTooBroad
					}
					more = true
					break
				}
				total += n
				matches = append(matches, rec)
			}
			scanned++
			lastID = id
			if len(matches) == limit {
				more = true
				break
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if more && lastID > afterID {
			examined = lastID
		}
		return nil
	})
	var berr *BudgetError
	if errors.As(err, &berr) {
		return nil, wm, true, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	if gap {
		return nil, wm, true, nil
	}
	return matches, examined, false, nil
}
