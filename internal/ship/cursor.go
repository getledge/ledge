package ship

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxCursorBytes = 4096

// ReadCursor loads a previously persisted journald __CURSOR from path.
// If path does not exist, it returns ("", nil).
func ReadCursor(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("open cursor file: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat cursor file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("cursor file must be a regular file")
	}
	if fi.Size() > maxCursorBytes {
		return "", errors.New("cursor file exceeds maximum size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCursorBytes+1))
	if err != nil {
		return "", fmt.Errorf("read cursor file: %w", err)
	}
	if len(data) > maxCursorBytes {
		return "", errors.New("cursor file exceeds maximum size")
	}
	cursor := strings.TrimSpace(string(data))
	if cursor == "" {
		return "", nil
	}
	if strings.ContainsAny(cursor, "\r\n\x00") {
		return "", errors.New("cursor file contains invalid control characters")
	}
	return cursor, nil
}

// WriteCursorAtomic writes cursor to path atomically via a temporary file in
// the same directory, chmod 0600, fsync, and rename.
func WriteCursorAtomic(path, cursor string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("cursor file path is empty")
	}
	cursor = strings.TrimSpace(cursor)
	if cursor == "" {
		return errors.New("cursor value is empty")
	}
	if len(cursor) > maxCursorBytes {
		return errors.New("cursor value exceeds maximum size")
	}
	if strings.ContainsAny(cursor, "\r\n\x00") {
		return errors.New("cursor value contains invalid control characters")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create cursor directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".ledge-cursor-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cursor file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp cursor file: %w", err)
	}
	if _, err := tmp.WriteString(cursor + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp cursor file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp cursor file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp cursor file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename cursor file: %w", err)
	}
	cleanup = false

	// Best-effort directory fsync so the rename is durable across power loss.
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}
