package sqlite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/argon2"
)

const (
	ownerArgonTime    = uint32(2)
	ownerArgonMemory  = uint32(64 * 1024)
	ownerArgonThreads = uint8(1)
	ownerArgonKeyLen  = uint32(32)
	ownerSaltLen      = 16
	MinOwnerPassLen   = 12
	MaxOwnerPassLen   = 128

	MaxOwnerPasskeys    = 10
	OwnerSetupLinkTTL   = 15 * time.Minute
	WebAuthnChallengeTT = 5 * time.Minute

	SessionStageFull          = "full"
	SessionStagePasskeyLogin  = "passkey_login"
	SessionStagePasskeyEnroll = "passkey_enroll"

	PurposePasskeyLogin    = "login"
	PurposePasskeyRegister = "register"
)

var (
	ownerUsernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	dummyOwnerSalt  = []byte("ledge-dummy-salt")
	dummyOwnerKey   = make([]byte, ownerArgonKeyLen)

	ErrLastPasskey  = errors.New("cannot remove the last passkey")
	ErrPasskeyLimit = errors.New("passkey limit reached")
	ErrChallenge    = errors.New("passkey challenge invalid, expired, or already used")
	ErrSetupInvalid = errors.New("setup link invalid, expired, or already used")
)

const createOwnerAuthTablesSQL = `
CREATE TABLE IF NOT EXISTS owner_accounts (
	username TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL,
	password_hash TEXT NOT NULL DEFAULT '',
	webauthn_handle BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_passkeys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL,
	cred_id BLOB NOT NULL UNIQUE,
	public_key BLOB NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	transports TEXT NOT NULL DEFAULT '',
	aaguid BLOB NOT NULL DEFAULT X'',
	attestation_type TEXT NOT NULL DEFAULT '',
	attestation_fmt TEXT NOT NULL DEFAULT '',
	backup_eligible INTEGER NOT NULL DEFAULT 0,
	backup_state INTEGER NOT NULL DEFAULT 0,
	name TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_used_at INTEGER,
	FOREIGN KEY (username) REFERENCES owner_accounts(username) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_owner_passkeys_user ON owner_passkeys(username, created_at, id);
CREATE TABLE IF NOT EXISTS owner_setup_links (
	token_hash TEXT PRIMARY KEY,
	username TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	used_at INTEGER,
	FOREIGN KEY (username) REFERENCES owner_accounts(username) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS webauthn_challenges (
	token_hash TEXT PRIMARY KEY,
	purpose TEXT NOT NULL,
	session_hash TEXT NOT NULL,
	data TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_totp (
	username TEXT PRIMARY KEY,
	secret BLOB NOT NULL,
	last_step INTEGER NOT NULL DEFAULT -1,
	confirmed_at INTEGER,
	created_at INTEGER NOT NULL,
	last_used_at INTEGER,
	FOREIGN KEY (username) REFERENCES owner_accounts(username) ON DELETE CASCADE
);
`

// OwnerAccount represents a local single-node operator account authenticated
// with Argon2id password + WebAuthn passkey 2FA.
type OwnerAccount struct {
	Username       string
	WorkspaceID    string
	PasswordHash   string
	WebAuthnHandle []byte
	CreatedAt      int64
	UpdatedAt      int64
}

// OwnerPasskey is one registered WebAuthn credential for an owner account.
type OwnerPasskey struct {
	ID                int64
	Username          string
	CredID            []byte
	PublicKey         []byte
	SignCount         uint32
	Transports        []string
	AAGUID            []byte
	AttestationType   string
	AttestationFormat string
	BackupEligible    bool
	BackupState       bool
	Name              string
	CreatedAt         int64
	LastUsedAt        *int64
}

// IsValidOwnerUsername reports whether u is a safe owner login username.
func IsValidOwnerUsername(u string) bool {
	return ownerUsernameRe.MatchString(u)
}

// CleanPasskeyName trims a passkey label to 1..60 printable characters.
func CleanPasskeyName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(name))
	if r := []rune(name); len(r) > 60 {
		name = strings.TrimSpace(string(r[:60]))
	}
	if name == "" {
		return "Passkey"
	}
	return name
}

// HashOwnerPassword hashes a password using Argon2id with a random 16-byte salt.
func HashOwnerPassword(password string) (string, error) {
	if len(password) < MinOwnerPassLen || len(password) > MaxOwnerPassLen {
		return "", fmt.Errorf("password must be %d-%d bytes", MinOwnerPassLen, MaxOwnerPassLen)
	}
	salt := make([]byte, ownerSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, ownerArgonTime, ownerArgonMemory, ownerArgonThreads, ownerArgonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, ownerArgonMemory, ownerArgonTime, ownerArgonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyOwnerPassword verifies a candidate password against an encoded Argon2id hash.
func VerifyOwnerPassword(encodedHash, password string) bool {
	if len(password) == 0 || len(password) > MaxOwnerPassLen {
		return false
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var mem, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false
	}
	if mem < 8*1024 || mem > 512*1024 || timeCost < 1 || timeCost > 16 || threads < 1 || threads > 8 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	wantKey, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(wantKey) < 16 || len(wantKey) > 64 {
		return false
	}
	gotKey := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(wantKey)))
	return subtle.ConstantTimeCompare(gotKey, wantKey) == 1
}

// VerifyOwnerPasswordDummy performs a constant-cost Argon2id derivation to avoid
// timing differences when a submitted username does not exist.
func VerifyOwnerPasswordDummy(password string) {
	if len(password) > MaxOwnerPassLen {
		password = password[:MaxOwnerPassLen]
	}
	got := argon2.IDKey([]byte(password), dummyOwnerSalt, ownerArgonTime, ownerArgonMemory, ownerArgonThreads, ownerArgonKeyLen)
	_ = subtle.ConstantTimeCompare(got, dummyOwnerKey)
}

func sha256HexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureOwnerAndCreateSetupLink creates or updates the owner account record and
// mints a single-use 15-minute setup link token (only its SHA-256 hash is stored).
// When resetPasskeys is true, existing passkeys and active owner sessions are cleared.
func (s *Store) EnsureOwnerAndCreateSetupLink(ctx context.Context, username, workspaceID string, resetPasskeys bool) (string, error) {
	if !IsValidOwnerUsername(username) || !IsValidIdentifier(workspaceID) {
		return "", ErrStorage
	}
	handle := make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return "", err
	}
	rawTok, err := randHexToken(32)
	if err != nil {
		return "", err
	}
	tokHash := sha256HexStr(rawTok)
	now := s.authNow().UTC()
	nowMicro := now.UnixMicro()
	expMicro := now.Add(OwnerSetupLinkTTL).UnixMicro()

	err = s.SubmitMaintenance(ctx, len(username)+len(workspaceID)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		_, err = tx.ExecContext(ctx, `INSERT INTO owner_accounts(username, workspace_id, password_hash, webauthn_handle, created_at, updated_at)
			VALUES(?, ?, '', ?, ?, ?)
			ON CONFLICT(username) DO UPDATE SET
				workspace_id = excluded.workspace_id,
				updated_at = excluded.updated_at`,
			username, workspaceID, handle, nowMicro, nowMicro)
		if err != nil {
			return err
		}
		if resetPasskeys {
			if _, err := tx.ExecContext(ctx, `DELETE FROM owner_passkeys WHERE username = ?`, username); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM owner_totp WHERE username = ?`, username); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE issuer = 'owner' AND subject = ? AND revoked_at IS NULL`, nowMicro, username); err != nil {
				return err
			}
		}
		// Invalidate any prior unused setup links for this user and prune expired links.
		if _, err := tx.ExecContext(ctx, `DELETE FROM owner_setup_links WHERE username = ? OR expires_at <= ?`, username, nowMicro); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO owner_setup_links(token_hash, username, created_at, expires_at) VALUES(?, ?, ?, ?)`,
			tokHash, username, nowMicro, expMicro); err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		return "", err
	}
	return rawTok, nil
}

// ValidateOwnerSetupLink checks an active, unused setup token without consuming it.
func (s *Store) ValidateOwnerSetupLink(ctx context.Context, rawToken string) (OwnerAccount, error) {
	if len(rawToken) != 64 {
		return OwnerAccount{}, ErrSetupInvalid
	}
	if _, err := hex.DecodeString(rawToken); err != nil {
		return OwnerAccount{}, ErrSetupInvalid
	}
	tokHash := sha256HexStr(rawToken)
	nowMicro := s.authNow().UTC().UnixMicro()
	var out OwnerAccount
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx, `SELECT a.username, a.workspace_id, a.password_hash, a.webauthn_handle, a.created_at, a.updated_at
			FROM owner_setup_links l
			JOIN owner_accounts a ON a.username = l.username
			WHERE l.token_hash = ? AND l.used_at IS NULL AND l.expires_at > ?`,
			tokHash, nowMicro).Scan(&out.Username, &out.WorkspaceID, &out.PasswordHash, &out.WebAuthnHandle, &out.CreatedAt, &out.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSetupInvalid
		}
		return err
	})
	return out, err
}

// ConsumeOwnerSetupLink atomically consumes a valid setup link, sets the
// owner's Argon2id password hash, revokes prior owner sessions, and returns the
// updated OwnerAccount.
func (s *Store) ConsumeOwnerSetupLink(ctx context.Context, rawToken, passwordHash string) (OwnerAccount, error) {
	if len(rawToken) != 64 || !strings.HasPrefix(passwordHash, "$argon2id$") {
		return OwnerAccount{}, ErrSetupInvalid
	}
	if _, err := hex.DecodeString(rawToken); err != nil {
		return OwnerAccount{}, ErrSetupInvalid
	}
	tokHash := sha256HexStr(rawToken)
	nowMicro := s.authNow().UTC().UnixMicro()
	var acct OwnerAccount
	err := s.SubmitMaintenance(ctx, len(passwordHash)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var username string
		err = tx.QueryRowContext(ctx, `SELECT username FROM owner_setup_links WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
			tokHash, nowMicro).Scan(&username)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSetupInvalid
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE owner_setup_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
			nowMicro, tokHash, nowMicro)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrSetupInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE owner_accounts SET password_hash = ?, updated_at = ? WHERE username = ?`,
			passwordHash, nowMicro, username); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE issuer = 'owner' AND subject = ? AND revoked_at IS NULL`,
			nowMicro, username); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT username, workspace_id, password_hash, webauthn_handle, created_at, updated_at FROM owner_accounts WHERE username = ?`,
			username).Scan(&acct.Username, &acct.WorkspaceID, &acct.PasswordHash, &acct.WebAuthnHandle, &acct.CreatedAt, &acct.UpdatedAt); err != nil {
			return err
		}
		return tx.Commit()
	})
	return acct, err
}

// GetOwnerAccount loads a local owner account by username.
func (s *Store) GetOwnerAccount(ctx context.Context, username string) (OwnerAccount, error) {
	if !IsValidOwnerUsername(username) {
		return OwnerAccount{}, ErrNotFound
	}
	var out OwnerAccount
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx, `SELECT username, workspace_id, password_hash, webauthn_handle, created_at, updated_at
			FROM owner_accounts WHERE username = ?`, username).Scan(
			&out.Username, &out.WorkspaceID, &out.PasswordHash, &out.WebAuthnHandle, &out.CreatedAt, &out.UpdatedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}

// ListOwnerPasskeys returns all registered passkeys for username, oldest first.
func (s *Store) ListOwnerPasskeys(ctx context.Context, username string) ([]OwnerPasskey, error) {
	if !IsValidOwnerUsername(username) {
		return nil, nil
	}
	var out []OwnerPasskey
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		rows, err := conn.QueryContext(ctx, `SELECT id, username, cred_id, public_key, sign_count, transports, aaguid,
			attestation_type, attestation_fmt, backup_eligible, backup_state, name, created_at, last_used_at
			FROM owner_passkeys WHERE username = ? ORDER BY created_at ASC, id ASC`, username)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p OwnerPasskey
			var tr string
			var be, bs int
			var lastUsed sql.NullInt64
			if err := rows.Scan(&p.ID, &p.Username, &p.CredID, &p.PublicKey, &p.SignCount, &tr, &p.AAGUID,
				&p.AttestationType, &p.AttestationFormat, &be, &bs, &p.Name, &p.CreatedAt, &lastUsed); err != nil {
				return err
			}
			if tr != "" {
				p.Transports = strings.Split(tr, ",")
			}
			p.BackupEligible = be == 1
			p.BackupState = bs == 1
			if lastUsed.Valid {
				v := lastUsed.Int64
				p.LastUsedAt = &v
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// AddOwnerPasskey stores a newly registered WebAuthn credential, enforcing MaxOwnerPasskeys.
func (s *Store) AddOwnerPasskey(ctx context.Context, p OwnerPasskey) (int64, error) {
	if !IsValidOwnerUsername(p.Username) || len(p.CredID) == 0 || len(p.PublicKey) == 0 {
		return 0, ErrStorage
	}
	p.Name = CleanPasskeyName(p.Name)
	if p.AAGUID == nil {
		p.AAGUID = []byte{}
	}
	nowMicro := s.authNow().UTC().UnixMicro()
	be, bs := 0, 0
	if p.BackupEligible {
		be = 1
	}
	if p.BackupState {
		bs = 1
	}
	tr := strings.Join(p.Transports, ",")
	var newID int64
	err := s.SubmitMaintenance(ctx, len(p.CredID)+len(p.PublicKey)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		var cnt int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM owner_passkeys WHERE username = ?`, p.Username).Scan(&cnt); err != nil {
			return err
		}
		if cnt >= MaxOwnerPasskeys {
			return ErrPasskeyLimit
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO owner_passkeys(
			username, cred_id, public_key, sign_count, transports, aaguid,
			attestation_type, attestation_fmt, backup_eligible, backup_state, name, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Username, p.CredID, p.PublicKey, p.SignCount, tr, p.AAGUID,
			p.AttestationType, p.AttestationFormat, be, bs, p.Name, nowMicro)
		if err != nil {
			return err
		}
		newID, err = res.LastInsertId()
		if err != nil {
			return err
		}
		return tx.Commit()
	})
	return newID, err
}

// RecordOwnerPasskeyUse updates sign_count, backup_state, and last_used_at after a verified login.
func (s *Store) RecordOwnerPasskeyUse(ctx context.Context, passkeyID int64, signCount uint32, backupState bool) error {
	nowMicro := s.authNow().UTC().UnixMicro()
	bs := 0
	if backupState {
		bs = 1
	}
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		_, err := s.writer.ExecContext(ctx, `UPDATE owner_passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?`,
			signCount, bs, nowMicro, passkeyID)
		if err != nil && isBusy(err) {
			return ErrBusy
		}
		return err
	})
}

// RemoveOwnerPasskey deletes a passkey if the user has at least 2 passkeys.
func (s *Store) RemoveOwnerPasskey(ctx context.Context, username string, passkeyID int64) error {
	if !IsValidOwnerUsername(username) || passkeyID <= 0 {
		return ErrNotFound
	}
	return s.SubmitMaintenance(ctx, 64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		var cnt int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM owner_passkeys WHERE username = ?`, username).Scan(&cnt); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM owner_passkeys WHERE username = ? AND id = ?`, username, passkeyID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
		if cnt <= 1 {
			return ErrLastPasskey
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM owner_passkeys WHERE username = ? AND id = ?`, username, passkeyID); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// SaveWebAuthnChallenge stores a single-use WebAuthn ceremony challenge bound
// to purpose and sessionHash.
func (s *Store) SaveWebAuthnChallenge(ctx context.Context, rawToken, purpose, sessionHash, data string) error {
	if len(rawToken) != 64 || purpose == "" || sessionHash == "" || data == "" {
		return ErrStorage
	}
	tokHash := sha256HexStr(rawToken)
	now := s.authNow().UTC()
	nowMicro := now.UnixMicro()
	expMicro := now.Add(WebAuthnChallengeTT).UnixMicro()
	return s.SubmitMaintenance(ctx, len(data)+128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		_, _ = tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE expires_at <= ? OR (session_hash = ? AND purpose = ?)`,
			nowMicro, sessionHash, purpose)
		if _, err := tx.ExecContext(ctx, `INSERT INTO webauthn_challenges(token_hash, purpose, session_hash, data, expires_at) VALUES(?, ?, ?, ?, ?)`,
			tokHash, purpose, sessionHash, data, expMicro); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// TakeWebAuthnChallenge atomically consumes and returns the WebAuthn session
// JSON if the token, purpose, sessionHash, and expiry all match.
func (s *Store) TakeWebAuthnChallenge(ctx context.Context, rawToken, purpose, sessionHash string) (string, error) {
	if len(rawToken) != 64 || purpose == "" || sessionHash == "" {
		return "", ErrChallenge
	}
	tokHash := sha256HexStr(rawToken)
	nowMicro := s.authNow().UTC().UnixMicro()
	var data string
	err := s.SubmitMaintenance(ctx, 128, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		err = tx.QueryRowContext(ctx, `SELECT data FROM webauthn_challenges WHERE token_hash = ? AND purpose = ? AND session_hash = ? AND expires_at > ?`,
			tokHash, purpose, sessionHash, nowMicro).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrChallenge
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE token_hash = ?`, tokHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrChallenge
		}
		return tx.Commit()
	})
	return data, err
}

// CreateStagedSession inserts a session with an explicit stage ('full',
// 'passkey_login', or 'passkey_enroll').
func (s *Store) CreateStagedSession(ctx context.Context, sess Session, stage string, revokePrev bool) error {
	if sess.SessionHash == "" || !idRe.MatchString(sess.WorkspaceID) || !validRole(sess.Role) || sess.Issuer == "" || sess.Subject == "" || sess.CSRF == "" {
		return ErrStorage
	}
	if stage == "" {
		stage = SessionStageFull
	}
	return s.SubmitMaintenance(ctx, len(sess.SessionHash)+len(sess.CSRF)+64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		now := s.authNow().UTC().UnixMicro()
		_, _ = tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)`, now, now-int64(time.Hour/time.Microsecond))
		if revokePrev {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE issuer = ? AND subject = ? AND revoked_at IS NULL`,
				now, sess.Issuer, sess.Subject); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sessions(session_hash, workspace_id, role, issuer, subject, csrf, created_at, expires_at, stage)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			sess.SessionHash, sess.WorkspaceID, sess.Role, sess.Issuer, sess.Subject, sess.CSRF, sess.CreatedAt, sess.ExpiresAt, stage)
		if err != nil {
			return err
		}
		return tx.Commit()
	})
}

// GetStagedSession loads an active, unrevoked session matching wantStage.
func (s *Store) GetStagedSession(ctx context.Context, sessionHash, wantStage string) (Session, error) {
	if sessionHash == "" || wantStage == "" {
		return Session{}, ErrUnauthorized
	}
	now := s.authNow().UTC().UnixMicro()
	var sess Session
	var revoked sql.NullInt64
	var stage string
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		err := conn.QueryRowContext(ctx, `SELECT session_hash, workspace_id, role, issuer, subject, csrf, created_at, expires_at, revoked_at, stage
			FROM sessions WHERE session_hash = ?`, sessionHash).Scan(
			&sess.SessionHash, &sess.WorkspaceID, &sess.Role, &sess.Issuer, &sess.Subject, &sess.CSRF, &sess.CreatedAt, &sess.ExpiresAt, &revoked, &stage)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if revoked.Valid || sess.ExpiresAt <= now || stage != wantStage {
			return ErrUnauthorized
		}
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	return sess, nil
}

// PromoteStagedSession atomically revokes oldHash and creates a new full session.
func (s *Store) PromoteStagedSession(ctx context.Context, oldHash string, newSess Session) error {
	if oldHash == "" || newSess.SessionHash == "" || !idRe.MatchString(newSess.WorkspaceID) || !validRole(newSess.Role) || newSess.CSRF == "" {
		return ErrStorage
	}
	now := s.authNow().UTC().UnixMicro()
	return s.SubmitMaintenance(ctx, 256, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL AND stage != 'full'`, now, oldHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrUnauthorized
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sessions(session_hash, workspace_id, role, issuer, subject, csrf, created_at, expires_at, stage)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			newSess.SessionHash, newSess.WorkspaceID, newSess.Role, newSess.Issuer, newSess.Subject, newSess.CSRF, newSess.CreatedAt, newSess.ExpiresAt, SessionStageFull)
		if err != nil {
			return err
		}
		return tx.Commit()
	})
}
