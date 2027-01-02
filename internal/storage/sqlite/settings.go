package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/getledge/ledge/internal/model"
)

// isAllowedSettingKey restricts public setting helpers so callers cannot overwrite
// internal durability keys (watermark, receipt_hi, cursor_mac, cursor_epoch).
func isAllowedSettingKey(key string) bool {
	switch key {
	case "update_mode":
		return true
	default:
		return false
	}
}

// GetSetting reads an operator-configurable instance setting from metadata.
// Missing keys return "", nil.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	if !isAllowedSettingKey(key) {
		return "", model.ErrValidation
	}
	var val string
	err := s.reader.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", ErrStorage
	}
	return val, nil
}

// SetSetting persists an operator-configurable instance setting in metadata
// through the serialized single writer.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if !isAllowedSettingKey(key) {
		return model.ErrValidation
	}
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > 128 {
		return model.ErrValidation
	}
	return s.submit(ctx, "", len(key)+len(value), classMaint, func(wctx context.Context) error {
		_, err := s.writer.ExecContext(wctx,
			`INSERT INTO metadata(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			key, value,
		)
		if err != nil {
			return ErrStorage
		}
		return nil
	})
}
