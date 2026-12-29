package sqlite

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
)

var ErrOpenFailed = errors.New("open failed")

// openNoFollow opens path with O_NOFOLLOW|O_CLOEXEC and verifies via fstat that
// the opened descriptor refers to a regular file, eliminating symlink/TOCTOU races.
func openNoFollow(path string, flags int, perm os.FileMode) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, perm)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, ErrOpenFailed
	}
	return f, fi, nil
}

func checkPrivateDirLstat(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ErrOpenFailed
	}
	if info.Mode().Perm()&0o077 != 0 {
		return ErrOpenFailed
	}
	return nil
}

func checkSidecarsBeforeConnect(abs string) error {
	for _, p := range []string{abs + "-wal", abs + "-shm", abs + "-journal"} {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return ErrOpenFailed
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrOpenFailed
		}
		f, fStat, err := openNoFollow(p, os.O_RDONLY, 0)
		if err != nil {
			return ErrOpenFailed
		}
		if fStat.Mode().Perm() != 0o600 {
			if err := f.Chmod(0o600); err != nil {
				f.Close()
				return ErrOpenFailed
			}
		}
		if err := f.Close(); err != nil {
			return ErrOpenFailed
		}
	}
	return nil
}

func prepareFile(path string) (*os.File, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", ErrOpenFailed
	}

	dir := filepath.Dir(abs)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", ErrOpenFailed
		}
	}
	if err := checkPrivateDirLstat(dir); err != nil {
		return nil, "", ErrOpenFailed
	}

	lockPath := abs + ".lock"
	lf, _, err := openNoFollow(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, "", ErrOpenFailed
	}
	if err := lf.Chmod(0o600); err != nil {
		lf.Close()
		return nil, "", ErrOpenFailed
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lf.Close()
		return nil, "", ErrOpenFailed
	}

	db, _, err := openNoFollow(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		lf.Close()
		return nil, "", ErrOpenFailed
	}
	if err := db.Chmod(0o600); err != nil {
		db.Close()
		lf.Close()
		return nil, "", ErrOpenFailed
	}
	if err := db.Close(); err != nil {
		lf.Close()
		return nil, "", ErrOpenFailed
	}

	if err := checkSidecarsBeforeConnect(abs); err != nil {
		lf.Close()
		return nil, "", ErrOpenFailed
	}

	u := url.URL{Scheme: "file", Path: abs}
	dsn := u.String()
	return lf, dsn, nil
}

// enforceSidecarPerms ensures the database file and any existing WAL/SHM/journal/lock
// sidecars are regular non-symlink files restricted to owner read/write (0600).
func enforceSidecarPerms(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for _, p := range []string{abs, abs + "-wal", abs + "-shm", abs + "-journal", abs + ".lock"} {
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrOpenFailed
		}
		if fi.Mode().Perm() != 0o600 {
			f, _, err := openNoFollow(p, os.O_RDONLY, 0)
			if err != nil {
				return err
			}
			chmodErr := f.Chmod(0o600)
			closeErr := f.Close()
			if chmodErr != nil {
				return chmodErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	return nil
}
