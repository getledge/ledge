package sqlite

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	SessionStageTOTPLogin  = "totp_login"
	SessionStageTOTPEnroll = "totp_enroll"

	totpPeriodSec   = int64(30)
	totpSkewSteps   = int64(1)
	totpSecretBytes = 20
)

var ErrTOTPInvalid = errors.New("invalid or already-used authenticator code")

// OwnerTOTPStatus reports non-secret TOTP enrollment metadata for an owner.
type OwnerTOTPStatus struct {
	Username    string
	Confirmed   bool
	CreatedAt   int64
	ConfirmedAt *int64
	LastUsedAt  *int64
}

// TOTPCodeAt computes the 6-digit RFC 6238 / RFC 4226 HMAC-SHA1 code for step.
func TOTPCodeAt(secret []byte, step int64) (string, error) {
	if len(secret) == 0 || step < 0 {
		return "", ErrTOTPInvalid
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// FormatTOTPSecret encodes raw secret bytes as unpadded RFC 4648 Base32.
func FormatTOTPSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// FormatTOTPSecretGrouped formats a Base32 secret in 4-character groups.
func FormatTOTPSecretGrouped(b32 string) string {
	var b strings.Builder
	for i := 0; i < len(b32); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(b32[i])
	}
	return b.String()
}

// BuildOTPAuthURI builds a standard otpauth://totp URI for authenticator apps.
func BuildOTPAuthURI(issuer, username, b32Secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(username)
	q := url.Values{}
	q.Set("secret", b32Secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// NormalizeTOTPCode strips spaces and hyphens and verifies exactly 6 ASCII digits.
func NormalizeTOTPCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(6)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c < '0' || c > '9' {
			return "", false
		}
		if b.Len() >= 6 {
			return "", false
		}
		b.WriteByte(c)
	}
	if b.Len() != 6 {
		return "", false
	}
	return b.String(), true
}

// VerifyTOTPCode validates a 6-digit TOTP code within ±1 time step around now,
// strictly rejecting any time step <= lastStep for replay protection.
func VerifyTOTPCode(secret []byte, rawCode string, now time.Time, lastStep int64) (int64, bool) {
	if len(secret) == 0 {
		return -1, false
	}
	code, ok := NormalizeTOTPCode(rawCode)
	if !ok {
		return -1, false
	}
	curStep := now.UTC().Unix() / totpPeriodSec
	matchedStep := int64(-1)
	matched := 0
	for delta := -totpSkewSteps; delta <= totpSkewSteps; delta++ {
		step := curStep + delta
		if step < 0 {
			continue
		}
		want, err := TOTPCodeAt(secret, step)
		if err != nil {
			continue
		}
		eq := subtle.ConstantTimeCompare([]byte(code), []byte(want))
		if eq == 1 && step > lastStep && matched == 0 {
			matched = 1
			matchedStep = step
		}
	}
	return matchedStep, matched == 1
}

// GetOwnerTOTPStatus returns non-secret TOTP metadata for username.
func (s *Store) GetOwnerTOTPStatus(ctx context.Context, username string) (OwnerTOTPStatus, error) {
	if !IsValidOwnerUsername(username) {
		return OwnerTOTPStatus{}, ErrNotFound
	}
	var out OwnerTOTPStatus
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		var confirmedAt, lastUsedAt sql.NullInt64
		err := conn.QueryRowContext(ctx, `SELECT username, created_at, confirmed_at, last_used_at
			FROM owner_totp WHERE username = ?`, username).Scan(
			&out.Username, &out.CreatedAt, &confirmedAt, &lastUsedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if confirmedAt.Valid {
			v := confirmedAt.Int64
			out.Confirmed = true
			out.ConfirmedAt = &v
		}
		if lastUsedAt.Valid {
			v := lastUsedAt.Int64
			out.LastUsedAt = &v
		}
		return nil
	})
	return out, err
}

// HasConfirmedOwnerTOTP reports whether username has a confirmed TOTP 2FA secret.
func (s *Store) HasConfirmedOwnerTOTP(ctx context.Context, username string) (bool, error) {
	st, err := s.GetOwnerTOTPStatus(ctx, username)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return st.Confirmed, nil
}

// GetPendingOwnerTOTP returns the existing unconfirmed TOTP secret for
// username without mutating the database. Returns ErrNotFound if no unconfirmed
// secret is pending (including if TOTP is already confirmed).
func (s *Store) GetPendingOwnerTOTP(ctx context.Context, username string) ([]byte, error) {
	if !IsValidOwnerUsername(username) {
		return nil, ErrNotFound
	}
	var secret []byte
	err := s.withReader(ctx, func(ctx context.Context, conn *sql.Conn, _ *progressBudget) error {
		var existing []byte
		err := conn.QueryRowContext(ctx, `SELECT secret FROM owner_totp WHERE username = ? AND confirmed_at IS NULL`, username).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if len(existing) != totpSecretBytes {
			return ErrNotFound
		}
		secret = append([]byte(nil), existing...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return secret, nil
}

// EnsurePendingOwnerTOTP returns the existing unconfirmed TOTP secret for
// username if one is already pending, or creates and stores a new unconfirmed
// 160-bit secret for enrollment.
func (s *Store) EnsurePendingOwnerTOTP(ctx context.Context, username string) ([]byte, error) {
	if !IsValidOwnerUsername(username) {
		return nil, ErrStorage
	}
	fresh := make([]byte, totpSecretBytes)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	nowMicro := s.authNow().UTC().UnixMicro()
	var secret []byte
	err := s.SubmitMaintenance(ctx, len(username)+totpSecretBytes+64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var existing []byte
		var confirmedAt sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT secret, confirmed_at FROM owner_totp WHERE username = ?`, username).Scan(&existing, &confirmedAt)
		if err == nil && !confirmedAt.Valid && len(existing) == totpSecretBytes {
			secret = append([]byte(nil), existing...)
			return tx.Commit()
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO owner_totp(username, secret, last_step, confirmed_at, created_at, last_used_at)
			VALUES(?, ?, -1, NULL, ?, NULL)
			ON CONFLICT(username) DO UPDATE SET
				secret = excluded.secret,
				last_step = -1,
				confirmed_at = NULL,
				created_at = excluded.created_at,
				last_used_at = NULL`,
			username, fresh, nowMicro)
		if err != nil {
			return err
		}
		secret = append([]byte(nil), fresh...)
		return tx.Commit()
	})
	if err != nil {
		return nil, err
	}
	return secret, nil
}

// ConfirmOwnerTOTP verifies a 6-digit code against a pending TOTP enrollment
// and marks it confirmed atomically with replay protection.
func (s *Store) ConfirmOwnerTOTP(ctx context.Context, username, code string) error {
	if !IsValidOwnerUsername(username) {
		return ErrTOTPInvalid
	}
	now := s.authNow().UTC()
	nowMicro := now.UnixMicro()
	return s.SubmitMaintenance(ctx, len(username)+64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var secret []byte
		var confirmedAt sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT secret, confirmed_at FROM owner_totp WHERE username = ?`, username).Scan(&secret, &confirmedAt)
		if errors.Is(err, sql.ErrNoRows) || confirmedAt.Valid {
			return ErrTOTPInvalid
		}
		if err != nil {
			return err
		}
		step, ok := VerifyTOTPCode(secret, code, now, -1)
		if !ok {
			return ErrTOTPInvalid
		}
		res, err := tx.ExecContext(ctx, `UPDATE owner_totp
			SET confirmed_at = ?, last_step = ?, last_used_at = ?
			WHERE username = ? AND confirmed_at IS NULL`,
			nowMicro, step, nowMicro, username)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrTOTPInvalid
		}
		return tx.Commit()
	})
}

// VerifyAndConsumeOwnerTOTP verifies a 6-digit code against an active confirmed
// TOTP secret and atomically advances last_step to prevent code replay.
func (s *Store) VerifyAndConsumeOwnerTOTP(ctx context.Context, username, code string) error {
	if !IsValidOwnerUsername(username) {
		return ErrTOTPInvalid
	}
	now := s.authNow().UTC()
	nowMicro := now.UnixMicro()
	return s.SubmitMaintenance(ctx, len(username)+64, func(ctx context.Context) error {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusy(err) {
				return ErrBusy
			}
			return err
		}
		defer tx.Rollback()

		var secret []byte
		var lastStep int64
		err = tx.QueryRowContext(ctx, `SELECT secret, last_step FROM owner_totp WHERE username = ? AND confirmed_at IS NOT NULL`, username).Scan(&secret, &lastStep)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTOTPInvalid
		}
		if err != nil {
			return err
		}
		step, ok := VerifyTOTPCode(secret, code, now, lastStep)
		if !ok {
			return ErrTOTPInvalid
		}
		res, err := tx.ExecContext(ctx, `UPDATE owner_totp
			SET last_step = ?, last_used_at = ?
			WHERE username = ? AND confirmed_at IS NOT NULL AND last_step < ?`,
			step, nowMicro, username, step)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrTOTPInvalid
		}
		return tx.Commit()
	})
}
