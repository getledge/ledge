package update

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

const (
	DefaultCacheFileName   = "update.json"
	DefaultStatusFileName  = "update-status.json"
	DefaultTriggerFileName = "update.request"
)

// Cache stores the last successful update check. It holds no secrets.
type Cache struct {
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
	Asset     string `json:"asset,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Notes     string `json:"notes,omitempty"`
	CheckedAt string `json:"checked_at,omitempty"`
}

// ApplyStatus records the last in-place update attempt result. It holds no secrets.
type ApplyStatus struct {
	State         string `json:"state"` // "running", "applied", "rolled_back", "refused", "failed"
	FromVersion   string `json:"from_version,omitempty"`
	TargetVersion string `json:"target_version,omitempty"`
	BackupName    string `json:"backup_name,omitempty"`
	Message       string `json:"message,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

// ReadCache reads a mode 0600 update cache file. A missing or empty file returns a zero Cache.
func ReadCache(path, repoSlug string) (Cache, error) {
	if repoSlug == "" {
		repoSlug = DefaultRepoSlug
	}
	raw, err := readPrivateJSONFile(path, 16*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Cache{}, nil
		}
		return Cache{}, err
	}
	if len(raw) == 0 {
		return Cache{}, nil
	}
	var c Cache
	if err := json.Unmarshal(raw, &c); err != nil {
		return Cache{}, errors.New("update cache is invalid")
	}
	if err := c.validate(repoSlug); err != nil {
		return Cache{}, err
	}
	return c, nil
}

// validate enforces that a cached release points only to the configured GitHub
// repository and names the expected server release asset.
func (c Cache) validate(repoSlug string) error {
	if !c.Available {
		return nil
	}
	if !IsValidReleaseTag(c.Version) {
		return errors.New("update cache version is invalid")
	}
	if !sha256RE.MatchString(c.SHA256) {
		return errors.New("update cache checksum is invalid")
	}
	wantAsset := serverAssetName(c.Version, runtime.GOOS, runtime.GOARCH)
	if c.Asset != wantAsset && c.Asset != serverAssetName(c.Version, "linux", "amd64") {
		return errors.New("update cache asset is invalid")
	}
	wantNotes := "https://github.com/" + repoSlug + "/releases/tag/" + c.Version
	if c.Notes != wantNotes {
		return errors.New("update cache notes url is invalid")
	}
	return nil
}

// WriteCache atomically writes the update check cache with mode 0600.
func WriteCache(path string, c Cache) error {
	return WriteCacheOwned(path, c, -1, -1)
}

// WriteCacheOwned atomically writes the update check cache with mode 0600 and
// optionally sets file ownership when uid >= 0 and gid >= 0 (used by root helper).
func WriteCacheOwned(path string, c Cache, uid, gid int) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateAtomic(path, raw, uid, gid)
}

// ReadStatus reads the last apply status file. Missing/empty returns zero ApplyStatus.
func ReadStatus(path string) (ApplyStatus, error) {
	raw, err := readPrivateJSONFile(path, 16*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ApplyStatus{}, nil
		}
		return ApplyStatus{}, err
	}
	if len(raw) == 0 {
		return ApplyStatus{}, nil
	}
	var st ApplyStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return ApplyStatus{}, errors.New("update status is invalid")
	}
	switch st.State {
	case "", "running", "applied", "rolled_back", "refused", "failed":
	default:
		return ApplyStatus{}, errors.New("update status state is invalid")
	}
	return st, nil
}

// WriteStatus atomically writes the apply status file with mode 0600.
func WriteStatus(path string, st ApplyStatus, uid, gid int) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateAtomic(path, raw, uid, gid)
}

// WriteTrigger atomically creates the trigger file watched by systemd ledge-update.path.
// The root helper ignores any contents of the trigger file and always fetches the latest
// verified release itself.
func WriteTrigger(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("invalid trigger path")
	}
	return writePrivateAtomic(path, []byte("update\n"), -1, -1)
}

// TriggerPending reports whether a trigger file is currently present.
func TriggerPending(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

func readPrivateJSONFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("file is not regular")
	}
	if fi.Mode().Perm()&0o177 != 0 {
		return nil, errors.New("file permissions must be private (0600)")
	}
	if fi.Size() > maxBytes {
		return nil, errors.New("file too large")
	}
	buf := make([]byte, fi.Size())
	n := 0
	for n < len(buf) {
		read, rerr := f.Read(buf[n:])
		n += read
		if rerr != nil {
			if n == len(buf) {
				break
			}
			return nil, rerr
		}
		if read == 0 {
			break
		}
	}
	return buf[:n], nil
}

func writePrivateAtomic(path string, raw []byte, uid, gid int) error {
	if path == "" {
		return errors.New("empty path")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ledge-update-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
