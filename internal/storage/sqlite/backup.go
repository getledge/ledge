package sqlite

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	backupManifestVersion    = 2
	backupCipherName         = "AES-256-GCM"
	backupChunkBytes         = 1 << 20 // 1 MiB streaming chunks
	maxBackupChunkBytes      = 4 << 20 // 4 MiB safety cap on restore
	maxBackupManifestBytes   = 64 << 10
	defaultBackupPages       = 64
	defaultBackupSleep       = 5 * time.Millisecond
	defaultBackupTimeout     = 5 * time.Minute
	defaultBackupBusyMax     = 20
	defaultBackupMaxRestarts = 16
	defaultBackupMaxAge      = 2 * time.Hour
)

var (
	ErrBackupInProgress      = errors.New("backup already in progress")
	ErrBackupInvalidConfig   = errors.New("invalid backup config")
	ErrBackupFailed          = errors.New("backup failed")
	ErrBackupRestartLimit    = errors.New("backup restart limit exceeded")
	ErrRestoreTargetNotEmpty = errors.New("restore target directory must not contain an existing database or WAL/SHM sidecars")
	ErrRestoreVerification   = errors.New("restore verification failed")
)

// BackupSentinels records core entity counts and commit watermark for recovery verification.
type BackupSentinels struct {
	Logs        int64 `json:"logs"`
	Receipts    int64 `json:"receipts"`
	Watermark   int64 `json:"watermark"`
	Sources     int64 `json:"sources"`
	Memberships int64 `json:"memberships"`
	ErrorIssues int64 `json:"error_issues,omitempty"`
	AlertRules  int64 `json:"alert_rules,omitempty"`
}

// BackupManifest describes one verified encrypted SQLite online snapshot.
type BackupManifest struct {
	Version          int             `json:"version"`
	CaptureStartUTC  string          `json:"capture_start_utc"`
	CaptureEndUTC    string          `json:"capture_end_utc"`
	SchemaVersion    int             `json:"schema_version"`
	Sentinels        BackupSentinels `json:"sentinels"`
	Watermark        int64           `json:"watermark"`
	PlaintextBytes   int64           `json:"plaintext_bytes"`
	PlaintextSHA256  string          `json:"plaintext_sha256"`
	CiphertextBytes  int64           `json:"ciphertext_bytes"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	Encrypted        bool            `json:"encrypted"`
	Cipher           string          `json:"cipher"`
	ChunkBytes       int             `json:"chunk_bytes"`
	NonceHex         string          `json:"nonce_hex"`
	SnapshotFile     string          `json:"snapshot_file"`
	ManifestFile     string          `json:"manifest_file,omitempty"`
	Restarts         int             `json:"restarts"`
}

// BackupConfig configures an incremental encrypted online SQLite backup.
type BackupConfig struct {
	DestDir        string
	StagingDir     string
	Key            []byte
	PagesPerStep   int
	StepSleep      time.Duration
	Timeout        time.Duration
	MaxBusyRetries int
	MaxRestarts    int
	BackupName     string
}

// RestoreConfig configures offline isolated restore from an encrypted backup.
type RestoreConfig struct {
	ManifestPath string
	SnapshotPath string
	TargetDir    string
	DBFileName   string
	Key          []byte
}

// RestoreReport summarizes a verified isolated restore.
type RestoreReport struct {
	TargetDBPath   string          `json:"target_db_path"`
	SchemaVersion  int             `json:"schema_version"`
	Sentinels      BackupSentinels `json:"sentinels"`
	OldCursorEpoch string          `json:"old_cursor_epoch"`
	NewCursorEpoch string          `json:"new_cursor_epoch"`
	IntegrityOK    bool            `json:"integrity_ok"`
	ForeignKeysOK  bool            `json:"foreign_keys_ok"`
	FTSOK          bool            `json:"fts_ok"`
	VerifiedSHA256 string          `json:"verified_sha256"`
}

type backupState struct {
	active atomic.Bool

	mu              sync.Mutex
	maxAge          time.Duration
	hasVerified     bool
	lastBackupStart time.Time
	lastBackupEnd   time.Time
	lastBackupOK    bool
	lastRestarts    int
	lastFailureAt   time.Time
}

func newBackupState() *backupState {
	return &backupState{
		maxAge: defaultBackupMaxAge,
	}
}

// SetBackupMaxAge configures the backup-age alarm threshold (default 2h).
func (s *Store) SetBackupMaxAge(d time.Duration) {
	if d <= 0 {
		d = defaultBackupMaxAge
	}
	s.backup.mu.Lock()
	s.backup.maxAge = d
	s.backup.mu.Unlock()
}

// OnlineBackup runs an incremental SQLite Online Backup from a dedicated
// read-only source connection, validates integrity/FK/FTS/sentinels offline,
// encrypts with chunked streaming AES-256-GCM, and publishes snapshot +
// manifest safely without overwriting existing snapshots.
// At most one backup may run concurrently (enforced both in-process and via
// DestDir/.backup.lock across processes); failures delete temp files, retain
// any prior verified snapshot, and record a backup-age alarm.
func (s *Store) OnlineBackup(ctx context.Context, cfg BackupConfig) (BackupManifest, error) {
	if !s.backup.active.CompareAndSwap(false, true) {
		return BackupManifest{}, ErrBackupInProgress
	}
	defer s.backup.active.Store(false)

	nowFn := s.now
	manifest, err := onlineBackupCore(ctx, s.dbPath, cfg, nowFn)
	if err != nil {
		s.backup.mu.Lock()
		s.backup.lastBackupOK = false
		s.backup.lastFailureAt = nowFn().UTC()
		s.backup.mu.Unlock()
		return BackupManifest{}, err
	}

	startT, _ := time.Parse(time.RFC3339Nano, manifest.CaptureStartUTC)
	endT, _ := time.Parse(time.RFC3339Nano, manifest.CaptureEndUTC)
	s.backup.mu.Lock()
	s.backup.hasVerified = true
	s.backup.lastBackupStart = startT
	s.backup.lastBackupEnd = endT
	s.backup.lastBackupOK = true
	s.backup.lastRestarts = manifest.Restarts
	s.backup.mu.Unlock()
	return manifest, nil
}

// OnlineBackupFile performs an online backup against dbPath using a dedicated
// read-only source connection (safe while the ledge service holds the DB lock).
// Concurrency across CLI and in-process backups is capped at 1 via DestDir/.backup.lock.
func OnlineBackupFile(ctx context.Context, dbPath string, cfg BackupConfig) (BackupManifest, error) {
	return onlineBackupCore(ctx, dbPath, cfg, time.Now)
}

func onlineBackupCore(ctx context.Context, dbPath string, cfg BackupConfig, nowFn func() time.Time) (BackupManifest, error) {
	if dbPath == "" || cfg.DestDir == "" || len(cfg.Key) != 32 {
		return BackupManifest{}, ErrBackupInvalidConfig
	}
	if cfg.StagingDir == "" {
		cfg.StagingDir = cfg.DestDir
	}
	if cfg.PagesPerStep <= 0 {
		cfg.PagesPerStep = defaultBackupPages
	}
	if cfg.StepSleep < 0 {
		cfg.StepSleep = 0
	} else if cfg.StepSleep == 0 {
		cfg.StepSleep = defaultBackupSleep
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultBackupTimeout
	}
	if cfg.MaxBusyRetries <= 0 {
		cfg.MaxBusyRetries = defaultBackupBusyMax
	}
	if cfg.MaxRestarts <= 0 {
		cfg.MaxRestarts = defaultBackupMaxRestarts
	}

	if err := ensurePrivateDir(cfg.DestDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: dest dir: %v", ErrBackupInvalidConfig, err)
	}
	if err := ensurePrivateDir(cfg.StagingDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: staging dir: %v", ErrBackupInvalidConfig, err)
	}

	// Share DestDir/.backup.lock across both CLI and in-process backups.
	lockPath := filepath.Join(cfg.DestDir, ".backup.lock")
	lf, _, err := openNoFollow(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: backup lock: %v", ErrBackupFailed, err)
	}
	defer lf.Close()
	if err := lf.Chmod(0o600); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: backup lock perms: %v", ErrBackupFailed, err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return BackupManifest{}, ErrBackupInProgress
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	absSrc, err := filepath.Abs(dbPath)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: source path: %v", ErrBackupInvalidConfig, err)
	}
	if srcDirInfo, err := os.Lstat(filepath.Dir(absSrc)); err != nil || srcDirInfo.Mode()&os.ModeSymlink != 0 || !srcDirInfo.IsDir() {
		return BackupManifest{}, fmt.Errorf("%w: source dir invalid", ErrBackupInvalidConfig)
	}
	srcFile, _, err := openNoFollow(absSrc, os.O_RDONLY, 0)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: source db invalid", ErrBackupInvalidConfig)
	}
	srcFile.Close()
	for _, sc := range []string{absSrc + "-wal", absSrc + "-shm", absSrc + "-journal"} {
		if fi, err := os.Lstat(sc); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return BackupManifest{}, fmt.Errorf("%w: source sidecar invalid", ErrBackupInvalidConfig)
			}
		} else if !os.IsNotExist(err) {
			return BackupManifest{}, fmt.Errorf("%w: source sidecar stat: %v", ErrBackupInvalidConfig, err)
		}
	}

	backupCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	var randSuffix [8]byte
	if _, err := rand.Read(randSuffix[:]); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: rand: %v", ErrBackupFailed, err)
	}
	suffixHex := hex.EncodeToString(randSuffix[:])

	// Stage plaintext DB in StagingDir, and always stage .enc and .manifest.json
	// inside DestDir so publishing never crosses filesystems (no EXDEV).
	tmpDBPath := filepath.Join(cfg.StagingDir, ".backup-tmp-"+suffixHex+".db")
	tmpEncPath := filepath.Join(cfg.DestDir, ".backup-tmp-"+suffixHex+".enc")
	tmpManPath := filepath.Join(cfg.DestDir, ".backup-tmp-"+suffixHex+".manifest.json")

	published := false
	defer func() {
		for _, p := range []string{tmpDBPath, tmpDBPath + "-wal", tmpDBPath + "-shm", tmpDBPath + "-journal"} {
			_ = os.Remove(p)
		}
		if !published {
			_ = os.Remove(tmpEncPath)
			_ = os.Remove(tmpManPath)
		}
	}()

	// Pre-create temp DB file with 0600 permissions without following symlinks.
	tf, _, err := openNoFollow(tmpDBPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: create staging db: %v", ErrBackupFailed, err)
	}
	if err := tf.Chmod(0o600); err != nil {
		tf.Close()
		return BackupManifest{}, fmt.Errorf("%w: chmod staging db: %v", ErrBackupFailed, err)
	}
	if err := tf.Close(); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: close staging db: %v", ErrBackupFailed, err)
	}

	captureStart := nowFn().UTC().Truncate(time.Microsecond)
	restarts, err := copySQLiteIncremental(backupCtx, absSrc, tmpDBPath, cfg)
	if err != nil {
		return BackupManifest{}, err
	}
	captureEnd := nowFn().UTC().Truncate(time.Microsecond)
	if captureEnd.Before(captureStart) {
		captureEnd = captureStart
	}

	// Sync completed staging snapshot and staging directory before verification.
	if err := fsyncFile(tmpDBPath); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: fsync snapshot: %v", ErrBackupFailed, err)
	}
	if err := fsyncDir(cfg.StagingDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: fsync staging dir: %v", ErrBackupFailed, err)
	}

	// Offline validation on the isolated staging snapshot.
	schemaVer, sentinels, err := verifyOfflineSnapshot(backupCtx, tmpDBPath)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: offline verify: %v", ErrBackupFailed, err)
	}
	if err := fsyncFile(tmpDBPath); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: fsync verified snapshot: %v", ErrBackupFailed, err)
	}

	plainBytes, plainSHA, err := hashFileStreaming(tmpDBPath)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: hash verified snapshot: %v", ErrBackupFailed, err)
	}

	baseName := sanitizeBackupName(cfg.BackupName)
	if baseName == "" {
		baseName = fmt.Sprintf("ledge-backup-%s-%s", captureStart.Format("20060102T150405Z"), suffixHex[:8])
	}
	snapFile := baseName + ".enc"
	manFile := baseName + ".manifest.json"
	if !validBaseFileName(snapFile) || !validBaseFileName(manFile) {
		return BackupManifest{}, fmt.Errorf("%w: invalid backup name", ErrBackupInvalidConfig)
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: nonce: %v", ErrBackupFailed, err)
	}

	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: cipher: %v", ErrBackupFailed, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: gcm: %v", ErrBackupFailed, err)
	}
	cipherBytes, _, err := expectedCiphertextBytes(plainBytes, backupChunkBytes, gcm.Overhead())
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: sizing: %v", ErrBackupFailed, err)
	}

	manifest := BackupManifest{
		Version:         backupManifestVersion,
		CaptureStartUTC: captureStart.Format(time.RFC3339Nano),
		CaptureEndUTC:   captureEnd.Format(time.RFC3339Nano),
		SchemaVersion:   schemaVer,
		Sentinels:       sentinels,
		Watermark:       sentinels.Watermark,
		PlaintextBytes:  plainBytes,
		PlaintextSHA256: plainSHA,
		CiphertextBytes: cipherBytes,
		Encrypted:       true,
		Cipher:          backupCipherName,
		ChunkBytes:      backupChunkBytes,
		NonceHex:        hex.EncodeToString(nonce[:]),
		SnapshotFile:    snapFile,
		ManifestFile:    manFile,
		Restarts:        restarts,
	}

	cipherSHA, err := encryptFileChunked(tmpDBPath, tmpEncPath, gcm, nonce, manifest)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: encrypt snapshot: %v", ErrBackupFailed, err)
	}
	manifest.CiphertextSHA256 = cipherSHA

	manJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: marshal manifest: %v", ErrBackupFailed, err)
	}
	manJSON = append(manJSON, '\n')
	if len(manJSON) > maxBackupManifestBytes {
		return BackupManifest{}, fmt.Errorf("%w: manifest exceeds size limit", ErrBackupFailed)
	}

	if err := writePrivateSynced(tmpManPath, manJSON); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: write manifest: %v", ErrBackupFailed, err)
	}

	finalSnapPath := filepath.Join(cfg.DestDir, snapFile)
	finalManPath := filepath.Join(cfg.DestDir, manFile)
	// Publish with os.Link + os.Remove so collisions refuse instead of overwriting prior snapshots.
	if err := os.Link(tmpEncPath, finalSnapPath); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: publish ciphertext: %v", ErrBackupFailed, err)
	}
	if err := os.Link(tmpManPath, finalManPath); err != nil {
		_ = os.Remove(finalSnapPath)
		return BackupManifest{}, fmt.Errorf("%w: publish manifest: %v", ErrBackupFailed, err)
	}
	_ = os.Remove(tmpEncPath)
	_ = os.Remove(tmpManPath)
	if err := fsyncDir(cfg.DestDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: fsync dest dir: %v", ErrBackupFailed, err)
	}
	published = true
	return manifest, nil
}

func copySQLiteIncremental(ctx context.Context, srcPath, dstPath string, cfg BackupConfig) (int, error) {
	srcU := url.URL{Scheme: "file", Path: srcPath}
	srcQ := srcU.Query()
	srcQ.Set("mode", "ro")
	srcQ.Set("_busy_timeout", "250")
	srcQ.Set("_query_only", "on")
	srcQ.Set("_foreign_keys", "on")
	srcU.RawQuery = srcQ.Encode()

	srcDB, err := sql.Open("sqlite3", srcU.String())
	if err != nil {
		return 0, fmt.Errorf("%w: open source: %v", ErrBackupFailed, err)
	}
	srcDB.SetMaxOpenConns(1)
	srcDB.SetMaxIdleConns(1)
	defer srcDB.Close()

	dstU := url.URL{Scheme: "file", Path: dstPath}
	dstQ := dstU.Query()
	dstQ.Set("_busy_timeout", "250")
	dstQ.Set("_synchronous", "FULL")
	dstQ.Set("_foreign_keys", "on")
	dstU.RawQuery = dstQ.Encode()

	dstDB, err := sql.Open("sqlite3", dstU.String())
	if err != nil {
		return 0, fmt.Errorf("%w: open dest: %v", ErrBackupFailed, err)
	}
	dstDB.SetMaxOpenConns(1)
	dstDB.SetMaxIdleConns(1)
	defer dstDB.Close()

	srcConn, err := srcDB.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: source conn: %v", ErrBackupFailed, err)
	}
	defer srcConn.Close()

	dstConn, err := dstDB.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: dest conn: %v", ErrBackupFailed, err)
	}
	defer dstConn.Close()

	var restarts int
	err = srcConn.Raw(func(srcRaw any) error {
		srcSQLite, ok := srcRaw.(*sqlite3.SQLiteConn)
		if !ok {
			return fmt.Errorf("%w: unexpected source driver conn", ErrBackupFailed)
		}
		return dstConn.Raw(func(dstRaw any) error {
			dstSQLite, ok := dstRaw.(*sqlite3.SQLiteConn)
			if !ok {
				return fmt.Errorf("%w: unexpected dest driver conn", ErrBackupFailed)
			}
			bk, err := dstSQLite.Backup("main", srcSQLite, "main")
			if err != nil {
				return fmt.Errorf("%w: init backup: %v", ErrBackupFailed, err)
			}
			finished := false
			defer func() {
				if !finished {
					_ = bk.Finish()
				}
			}()

			busyRetries := 0
			prevRemaining := -1
			for {
				if err := ctx.Err(); err != nil {
					return fmt.Errorf("%w: %v", ErrBackupFailed, err)
				}
				done, stepErr := bk.Step(cfg.PagesPerStep)
				if stepErr != nil {
					if isBusy(stepErr) {
						busyRetries++
						if busyRetries > cfg.MaxBusyRetries {
							return fmt.Errorf("%w: busy retry budget exhausted: %v", ErrBackupFailed, stepErr)
						}
						delay := time.Duration(5+mrand.IntN(20)) * time.Millisecond
						t := time.NewTimer(delay)
						select {
						case <-t.C:
						case <-ctx.Done():
							t.Stop()
							return fmt.Errorf("%w: %v", ErrBackupFailed, ctx.Err())
						}
						continue
					}
					return fmt.Errorf("%w: step: %v", ErrBackupFailed, stepErr)
				}
				busyRetries = 0
				rem := bk.Remaining()
				if prevRemaining > 0 && rem >= prevRemaining {
					restarts++
					if cfg.MaxRestarts > 0 && restarts > cfg.MaxRestarts {
						return ErrBackupRestartLimit
					}
				}
				prevRemaining = rem
				if done {
					break
				}
				if cfg.StepSleep > 0 {
					t := time.NewTimer(cfg.StepSleep)
					select {
					case <-t.C:
					case <-ctx.Done():
						t.Stop()
						return fmt.Errorf("%w: %v", ErrBackupFailed, ctx.Err())
					}
				}
			}
			finished = true
			if err := bk.Finish(); err != nil {
				return fmt.Errorf("%w: finish: %v", ErrBackupFailed, err)
			}
			return nil
		})
	})
	if err != nil {
		return restarts, err
	}
	if err := dstConn.Close(); err != nil {
		return restarts, fmt.Errorf("%w: close dest conn: %v", ErrBackupFailed, err)
	}
	if err := dstDB.Close(); err != nil {
		return restarts, fmt.Errorf("%w: close dest db: %v", ErrBackupFailed, err)
	}
	return restarts, nil
}

func verifyOfflineSnapshot(ctx context.Context, dbPath string) (int, BackupSentinels, error) {
	u := url.URL{Scheme: "file", Path: dbPath}
	q := u.Query()
	q.Set("_foreign_keys", "on")
	q.Set("_busy_timeout", "250")
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return 0, BackupSentinels{}, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()

	if _, err := verifyDBIntegrity(ctx, db); err != nil {
		return 0, BackupSentinels{}, err
	}

	var schemaVer int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schemaVer); err != nil {
		return 0, BackupSentinels{}, err
	}
	sentinels, err := querySentinels(ctx, db)
	if err != nil {
		return 0, BackupSentinels{}, err
	}

	// Ensure no uncheckpointed WAL frames remain before hashing the single file.
	var busy int
	var logF, ckptF int64
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF); err != nil {
		return 0, BackupSentinels{}, err
	}
	if busy != 0 || (logF > 0 && ckptF < logF) {
		return 0, BackupSentinels{}, fmt.Errorf("offline snapshot truncate checkpoint incomplete (busy=%d log=%d ckpt=%d)", busy, logF, ckptF)
	}
	if err := db.Close(); err != nil {
		return 0, BackupSentinels{}, err
	}
	if fileSizeBytes(dbPath+"-wal") > 0 {
		return 0, BackupSentinels{}, errors.New("offline snapshot retained non-empty WAL sidecar")
	}
	return schemaVer, sentinels, nil
}

func querySentinels(ctx context.Context, db *sql.DB) (BackupSentinels, error) {
	var s BackupSentinels
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM logs`).Scan(&s.Logs); err != nil {
		return s, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM receipts`).Scan(&s.Receipts); err != nil {
		return s, err
	}
	var wmStr string
	if err := db.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='watermark'`).Scan(&wmStr); err != nil {
		return s, err
	}
	wm, err := strconv.ParseInt(wmStr, 10, 64)
	if err != nil || wm < 0 {
		return s, fmt.Errorf("invalid watermark %q", wmStr)
	}
	s.Watermark = wm
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources`).Scan(&s.Sources); err != nil {
		return s, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memberships`).Scan(&s.Memberships); err != nil {
		return s, err
	}
	var hasErrorIssues int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='error_issues'`).Scan(&hasErrorIssues); err != nil {
		return s, err
	}
	if hasErrorIssues == 1 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_issues`).Scan(&s.ErrorIssues); err != nil {
			return s, err
		}
	}
	var hasAlertRules int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='alert_rules'`).Scan(&hasAlertRules); err != nil {
		return s, err
	}
	if hasAlertRules == 1 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_rules`).Scan(&s.AlertRules); err != nil {
			return s, err
		}
	}
	return s, nil
}

// RestoreFromBackup verifies the manifest and checksums, stream-decrypts the
// chunked AES-256-GCM snapshot offline into a clean isolated 0700 directory
// (refusing any directory with an existing DB or WAL/SHM/journal/lock files),
// validates integrity/FK/FTS/sentinels BEFORE opening via Store.Open, publishes
// with os.Link (EEXIST-safe), rotates BOTH cursor_epoch and cursor_mac to
// invalidate all pre-restore cursors (including epoch-collision cursors),
// runs explicit PRAGMA wal_checkpoint(TRUNCATE), and enforces 0600 permissions.
func RestoreFromBackup(ctx context.Context, cfg RestoreConfig) (RestoreReport, error) {
	if cfg.ManifestPath == "" || cfg.TargetDir == "" || len(cfg.Key) != 32 {
		return RestoreReport{}, ErrBackupInvalidConfig
	}
	if cfg.DBFileName == "" {
		cfg.DBFileName = "ledge.db"
	}
	if !validBaseFileName(cfg.DBFileName) {
		return RestoreReport{}, ErrBackupInvalidConfig
	}

	absTarget, err := filepath.Abs(cfg.TargetDir)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: target dir: %v", ErrBackupInvalidConfig, err)
	}
	if err := ensureCleanRestoreDir(absTarget, cfg.DBFileName); err != nil {
		return RestoreReport{}, err
	}

	// Load and strictly validate manifest (<=64 KiB, no symlinks, no trailing tokens).
	man, nonce, err := readManifestFile(cfg.ManifestPath)
	if err != nil {
		return RestoreReport{}, err
	}

	snapPath := cfg.SnapshotPath
	if snapPath == "" {
		snapPath = filepath.Join(filepath.Dir(cfg.ManifestPath), man.SnapshotFile)
	}

	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: cipher: %v", ErrRestoreVerification, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: gcm: %v", ErrRestoreVerification, err)
	}

	var randSuffix [8]byte
	if _, err := rand.Read(randSuffix[:]); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: rand: %v", ErrRestoreVerification, err)
	}
	suffixHex := hex.EncodeToString(randSuffix[:])

	targetDBPath := filepath.Join(absTarget, cfg.DBFileName)
	tmpRestorePath := filepath.Join(absTarget, ".restore-tmp-"+suffixHex+".db")

	restoredOK := false
	linkedTarget := false
	defer func() {
		for _, p := range []string{tmpRestorePath, tmpRestorePath + "-wal", tmpRestorePath + "-shm", tmpRestorePath + "-journal"} {
			_ = os.Remove(p)
		}
		if !restoredOK && linkedTarget {
			for _, p := range []string{targetDBPath, targetDBPath + "-wal", targetDBPath + "-shm", targetDBPath + "-journal", targetDBPath + ".lock"} {
				_ = os.Remove(p)
			}
		}
	}()

	gotPlainSHA, err := decryptFileChunked(snapPath, tmpRestorePath, gcm, nonce, man)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: %v", ErrRestoreVerification, err)
	}

	// Offline integrity, FK, FTS5, and sentinel verification BEFORE calling Open.
	offlineSchemaVer, offlineSentinels, err := verifyOfflineSnapshot(ctx, tmpRestorePath)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: offline verify: %v", ErrRestoreVerification, err)
	}
	if offlineSchemaVer != man.SchemaVersion || offlineSentinels != man.Sentinels || offlineSentinels.Watermark != man.Watermark {
		return RestoreReport{}, fmt.Errorf("%w: sentinel mismatch (got %+v schema=%d, want %+v schema=%d)",
			ErrRestoreVerification, offlineSentinels, offlineSchemaVer, man.Sentinels, man.SchemaVersion)
	}
	if err := fsyncFile(tmpRestorePath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: fsync staging restore db: %v", ErrRestoreVerification, err)
	}

	// Publish atomically with os.Link (EEXIST-safe) so we never clobber an existing DB.
	if err := os.Link(tmpRestorePath, targetDBPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return RestoreReport{}, ErrRestoreTargetNotEmpty
		}
		return RestoreReport{}, fmt.Errorf("%w: place restored db: %v", ErrRestoreVerification, err)
	}
	linkedTarget = true
	_ = os.Remove(tmpRestorePath)
	if err := fsyncDir(absTarget); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: fsync target dir: %v", ErrRestoreVerification, err)
	}

	// Open with Store.Open to initialize/verify all PRAGMAs, SQLite version, FTS5/JSON, and 0600 perms.
	store, err := Open(targetDBPath)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: open restored db: %v", ErrRestoreVerification, err)
	}
	defer store.Close()

	// Verify integrity, FK, and FTS5 external-content consistency via Store as well.
	integ, err := store.VerifyFTSIntegrity(ctx)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: %v", ErrRestoreVerification, err)
	}

	// Re-verify schema version & sentinels and atomically rotate BOTH cursor_epoch
	// AND cursor_mac (fresh 32-byte random key) so pre-restore cursors cannot be
	// replayed even across epoch collisions.
	var schemaVer int
	var gotSentinels BackupSentinels
	var oldEpoch, newEpoch string
	if err := store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		tx, err := store.writer.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()

		if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schemaVer); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM logs`).Scan(&gotSentinels.Logs); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM receipts`).Scan(&gotSentinels.Receipts); err != nil {
			return err
		}
		var wmStr string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='watermark'`).Scan(&wmStr); err != nil {
			return err
		}
		wm, err := strconv.ParseInt(wmStr, 10, 64)
		if err != nil || wm < 0 {
			return fmt.Errorf("invalid watermark %q", wmStr)
		}
		gotSentinels.Watermark = wm
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources`).Scan(&gotSentinels.Sources); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM memberships`).Scan(&gotSentinels.Memberships); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_issues`).Scan(&gotSentinels.ErrorIssues); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_rules`).Scan(&gotSentinels.AlertRules); err != nil {
			return err
		}
		if schemaVer != man.SchemaVersion || gotSentinels != man.Sentinels || gotSentinels.Watermark != man.Watermark {
			return fmt.Errorf("sentinel mismatch (got %+v schema=%d, want %+v schema=%d)",
				gotSentinels, schemaVer, man.Sentinels, man.SchemaVersion)
		}

		var oldMAC string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='cursor_mac'`).Scan(&oldMAC); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='cursor_epoch'`).Scan(&oldEpoch); err != nil {
			return err
		}
		nextEpoch, err := epochNext(oldEpoch)
		if err != nil {
			return err
		}
		var newMAC [32]byte
		if _, err := rand.Read(newMAC[:]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE metadata SET value=? WHERE key='cursor_epoch'`, nextEpoch); err != nil {
			return err
		}
		if oldMAC != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(key, value) VALUES('prev_cursor_mac', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, oldMAC); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(key, value) VALUES('cursor_mac', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, hex.EncodeToString(newMAC[:])); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		newEpoch = nextEpoch
		return nil
	}); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: finalize restored metadata: %v", ErrRestoreVerification, err)
	}
	if newEpoch == "" || newEpoch == oldEpoch {
		return RestoreReport{}, fmt.Errorf("%w: cursor_epoch did not advance", ErrRestoreVerification)
	}

	// Explicit TRUNCATE checkpoint verifying busy == 0 and -wal size == 0.
	var busy int
	var logF, ckptF int64
	if err := store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		return store.writer.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logF, &ckptF)
	}); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: checkpoint restored db: %v", ErrRestoreVerification, err)
	}
	if busy != 0 || (logF > 0 && ckptF < logF) {
		return RestoreReport{}, fmt.Errorf("%w: truncate checkpoint incomplete (busy=%d log=%d ckpt=%d)", ErrRestoreVerification, busy, logF, ckptF)
	}
	if walSize := fileSizeBytes(targetDBPath + "-wal"); walSize != 0 {
		return RestoreReport{}, fmt.Errorf("%w: restored db retained non-empty WAL (%d bytes)", ErrRestoreVerification, walSize)
	}

	if err := enforceSidecarPerms(targetDBPath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: perms: %v", ErrRestoreVerification, err)
	}
	if err := store.Close(); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: close restored db: %v", ErrRestoreVerification, err)
	}
	if walSize := fileSizeBytes(targetDBPath + "-wal"); walSize != 0 {
		return RestoreReport{}, fmt.Errorf("%w: restored db retained non-empty WAL after close (%d bytes)", ErrRestoreVerification, walSize)
	}
	if err := enforceSidecarPerms(targetDBPath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: final perms: %v", ErrRestoreVerification, err)
	}
	if err := fsyncFile(targetDBPath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: fsync final db: %v", ErrRestoreVerification, err)
	}
	if err := fsyncDir(absTarget); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: fsync final dir: %v", ErrRestoreVerification, err)
	}

	restoredOK = true
	return RestoreReport{
		TargetDBPath:   targetDBPath,
		SchemaVersion:  schemaVer,
		Sentinels:      gotSentinels,
		OldCursorEpoch: oldEpoch,
		NewCursorEpoch: newEpoch,
		IntegrityOK:    integ.IntegrityOK,
		ForeignKeysOK:  integ.ForeignKeysOK,
		FTSOK:          integ.FTSOK,
		VerifiedSHA256: gotPlainSHA,
	}, nil
}

func (s *Store) backupDiagnostics() (lastOK bool, ageSec int64, ageAlarm bool, restarts int) {
	if s.backup == nil {
		return false, -1, false, 0
	}
	s.backup.mu.Lock()
	defer s.backup.mu.Unlock()
	restarts = s.backup.lastRestarts
	lastOK = s.backup.lastBackupOK
	if !s.backup.hasVerified {
		ageSec = -1
		ageAlarm = !s.backup.lastFailureAt.IsZero()
		return lastOK, ageSec, ageAlarm, restarts
	}
	age := s.now().UTC().Sub(s.backup.lastBackupStart)
	if age < 0 {
		age = 0
	}
	ageSec = int64(age / time.Second)
	ageAlarm = !s.backup.lastBackupOK || age > s.backup.maxAge
	return lastOK, ageSec, ageAlarm, restarts
}

type chunkAADPayload struct {
	Version         int             `json:"version"`
	CaptureStartUTC string          `json:"capture_start_utc"`
	CaptureEndUTC   string          `json:"capture_end_utc"`
	SchemaVersion   int             `json:"schema_version"`
	Sentinels       BackupSentinels `json:"sentinels"`
	Watermark       int64           `json:"watermark"`
	PlaintextBytes  int64           `json:"plaintext_bytes"`
	PlaintextSHA256 string          `json:"plaintext_sha256"`
	CiphertextBytes int64           `json:"ciphertext_bytes"`
	Encrypted       bool            `json:"encrypted"`
	Cipher          string          `json:"cipher"`
	ChunkBytes      int             `json:"chunk_bytes"`
	NonceHex        string          `json:"nonce_hex"`
	SnapshotFile    string          `json:"snapshot_file"`
	ChunkIndex      uint64          `json:"chunk_index"`
	Final           bool            `json:"final"`
}

func marshalChunkAAD(m BackupManifest, chunkIndex uint64, final bool) ([]byte, error) {
	return json.Marshal(chunkAADPayload{
		Version:         m.Version,
		CaptureStartUTC: m.CaptureStartUTC,
		CaptureEndUTC:   m.CaptureEndUTC,
		SchemaVersion:   m.SchemaVersion,
		Sentinels:       m.Sentinels,
		Watermark:       m.Watermark,
		PlaintextBytes:  m.PlaintextBytes,
		PlaintextSHA256: m.PlaintextSHA256,
		CiphertextBytes: m.CiphertextBytes,
		Encrypted:       m.Encrypted,
		Cipher:          m.Cipher,
		ChunkBytes:      m.ChunkBytes,
		NonceHex:        m.NonceHex,
		SnapshotFile:    m.SnapshotFile,
		ChunkIndex:      chunkIndex,
		Final:           final,
	})
}

func deriveChunkNonce(base [12]byte, chunkIndex uint64) []byte {
	var nonce [12]byte
	copy(nonce[:], base[:])
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idx[i]
	}
	return nonce[:]
}

func expectedCiphertextBytes(plaintextBytes int64, chunkBytes int, overhead int) (int64, int64, error) {
	if plaintextBytes <= 0 || chunkBytes <= 0 || overhead <= 0 {
		return 0, 0, errors.New("invalid chunked backup sizing")
	}
	cb := int64(chunkBytes)
	numChunks := (plaintextBytes-1)/cb + 1
	oh := int64(overhead)
	if numChunks > (math.MaxInt64-plaintextBytes)/oh {
		return 0, 0, errors.New("ciphertext size overflow")
	}
	return plaintextBytes + numChunks*oh, numChunks, nil
}

func hashFileStreaming(path string) (int64, string, error) {
	f, fi, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	n, err := io.CopyBuffer(h, f, buf)
	if err != nil {
		return 0, "", err
	}
	if n != fi.Size() || n <= 0 {
		return 0, "", errors.New("unexpected snapshot plaintext size")
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func encryptFileChunked(plainPath, encPath string, gcm cipher.AEAD, baseNonce [12]byte, man BackupManifest) (string, error) {
	plainFile, plainFI, err := openNoFollow(plainPath, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer plainFile.Close()
	if plainFI.Size() != man.PlaintextBytes {
		return "", errors.New("plaintext size changed before encryption")
	}

	expectedCT, numChunks, err := expectedCiphertextBytes(man.PlaintextBytes, man.ChunkBytes, gcm.Overhead())
	if err != nil || expectedCT != man.CiphertextBytes {
		return "", errors.New("ciphertext sizing mismatch")
	}

	encFile, _, err := openNoFollow(encPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if err := encFile.Chmod(0o600); err != nil {
		encFile.Close()
		return "", err
	}

	plainBuf := make([]byte, man.ChunkBytes)
	cipherBuf := make([]byte, 0, man.ChunkBytes+gcm.Overhead())
	plainHash := sha256.New()
	cipherHash := sha256.New()

	remaining := man.PlaintextBytes
	var writtenCT int64
	for i := int64(0); i < numChunks; i++ {
		chunkLen := int64(man.ChunkBytes)
		if remaining < chunkLen {
			chunkLen = remaining
		}
		if _, err := io.ReadFull(plainFile, plainBuf[:chunkLen]); err != nil {
			encFile.Close()
			return "", err
		}
		plainHash.Write(plainBuf[:chunkLen])

		aad, err := marshalChunkAAD(man, uint64(i), i == numChunks-1)
		if err != nil {
			encFile.Close()
			return "", err
		}
		ct := gcm.Seal(cipherBuf[:0], deriveChunkNonce(baseNonce, uint64(i)), plainBuf[:chunkLen], aad)
		if _, err := encFile.Write(ct); err != nil {
			encFile.Close()
			return "", err
		}
		cipherHash.Write(ct)
		writtenCT += int64(len(ct))
		remaining -= chunkLen
	}

	var extra [1]byte
	if n, err := plainFile.Read(extra[:]); n != 0 || err != io.EOF {
		encFile.Close()
		return "", errors.New("unexpected trailing plaintext bytes")
	}
	if remaining != 0 || writtenCT != man.CiphertextBytes {
		encFile.Close()
		return "", errors.New("chunked encryption length mismatch")
	}
	gotPlainSHA := hex.EncodeToString(plainHash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotPlainSHA), []byte(man.PlaintextSHA256)) != 1 {
		encFile.Close()
		return "", errors.New("plaintext mutated during streaming encryption")
	}
	if err := encFile.Sync(); err != nil {
		encFile.Close()
		return "", err
	}
	if err := encFile.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(cipherHash.Sum(nil)), nil
}

func decryptFileChunked(snapPath, outPath string, gcm cipher.AEAD, baseNonce [12]byte, man BackupManifest) (string, error) {
	snapFile, snapFI, err := openNoFollow(snapPath, os.O_RDONLY, 0)
	if err != nil {
		return "", fmt.Errorf("open snapshot: %v", err)
	}
	defer snapFile.Close()
	if snapFI.Size() != man.CiphertextBytes {
		return "", fmt.Errorf("ciphertext length mismatch: got %d want %d", snapFI.Size(), man.CiphertextBytes)
	}

	expectedCT, numChunks, err := expectedCiphertextBytes(man.PlaintextBytes, man.ChunkBytes, gcm.Overhead())
	if err != nil || expectedCT != man.CiphertextBytes {
		return "", errors.New("manifest ciphertext length inconsistent with chunk framing")
	}

	outFile, _, err := openNoFollow(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("create staging restore db: %v", err)
	}
	if err := outFile.Chmod(0o600); err != nil {
		outFile.Close()
		return "", err
	}

	overhead := int64(gcm.Overhead())
	cipherBuf := make([]byte, man.ChunkBytes+gcm.Overhead())
	plainBuf := make([]byte, 0, man.ChunkBytes)
	cipherHash := sha256.New()
	plainHash := sha256.New()

	remainingPlain := man.PlaintextBytes
	var readCT int64
	var writtenPlain int64
	for i := int64(0); i < numChunks; i++ {
		plainLen := int64(man.ChunkBytes)
		if remainingPlain < plainLen {
			plainLen = remainingPlain
		}
		cipherLen := plainLen + overhead
		if _, err := io.ReadFull(snapFile, cipherBuf[:cipherLen]); err != nil {
			outFile.Close()
			return "", fmt.Errorf("read chunk %d: %v", i, err)
		}
		cipherHash.Write(cipherBuf[:cipherLen])
		readCT += cipherLen

		aad, err := marshalChunkAAD(man, uint64(i), i == numChunks-1)
		if err != nil {
			outFile.Close()
			return "", err
		}
		pt, err := gcm.Open(plainBuf[:0], deriveChunkNonce(baseNonce, uint64(i)), cipherBuf[:cipherLen], aad)
		if err != nil {
			outFile.Close()
			return "", fmt.Errorf("decrypt/authenticate chunk %d failed: %v", i, err)
		}
		if int64(len(pt)) != plainLen {
			outFile.Close()
			return "", fmt.Errorf("decrypted chunk %d length mismatch", i)
		}
		if _, err := outFile.Write(pt); err != nil {
			outFile.Close()
			return "", fmt.Errorf("write restored chunk %d: %v", i, err)
		}
		plainHash.Write(pt)
		writtenPlain += int64(len(pt))
		remainingPlain -= plainLen
	}

	var extra [1]byte
	if n, err := snapFile.Read(extra[:]); n != 0 || err != io.EOF {
		outFile.Close()
		return "", errors.New("snapshot contains trailing bytes")
	}
	if readCT != man.CiphertextBytes || writtenPlain != man.PlaintextBytes || remainingPlain != 0 {
		outFile.Close()
		return "", errors.New("restored byte lengths do not match manifest")
	}

	gotCipherSHA := hex.EncodeToString(cipherHash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotCipherSHA), []byte(man.CiphertextSHA256)) != 1 {
		outFile.Close()
		return "", errors.New("ciphertext checksum mismatch")
	}
	gotPlainSHA := hex.EncodeToString(plainHash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotPlainSHA), []byte(man.PlaintextSHA256)) != 1 {
		outFile.Close()
		return "", errors.New("plaintext checksum mismatch")
	}
	if err := outFile.Sync(); err != nil {
		outFile.Close()
		return "", err
	}
	if err := outFile.Close(); err != nil {
		return "", err
	}
	return gotPlainSHA, nil
}

func readManifestFile(path string) (BackupManifest, [12]byte, error) {
	var zeroNonce [12]byte
	f, fi, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: read manifest: %v", ErrRestoreVerification, err)
	}
	defer f.Close()
	if fi.Size() <= 0 || fi.Size() > maxBackupManifestBytes {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: manifest size out of bounds", ErrRestoreVerification)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBackupManifestBytes+1))
	if err != nil {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: read manifest: %v", ErrRestoreVerification, err)
	}
	if len(raw) > maxBackupManifestBytes {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: manifest exceeds %d bytes", ErrRestoreVerification, maxBackupManifestBytes)
	}

	var man BackupManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&man); err != nil {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: parse manifest: %v", ErrRestoreVerification, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: trailing manifest tokens", ErrRestoreVerification)
	}

	if man.Version != backupManifestVersion || !man.Encrypted || man.Cipher != backupCipherName {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: unsupported manifest format", ErrRestoreVerification)
	}
	if man.ChunkBytes <= 0 || man.ChunkBytes > maxBackupChunkBytes {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid chunk_bytes", ErrRestoreVerification)
	}
	if man.PlaintextBytes <= 0 || man.CiphertextBytes <= 0 {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid byte lengths", ErrRestoreVerification)
	}
	if man.SchemaVersion <= 0 || man.Watermark < 0 ||
		man.Sentinels.Logs < 0 || man.Sentinels.Receipts < 0 ||
		man.Sentinels.Watermark < 0 || man.Sentinels.Sources < 0 || man.Sentinels.Memberships < 0 ||
		man.Sentinels.ErrorIssues < 0 ||
		man.Watermark != man.Sentinels.Watermark {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid manifest metadata", ErrRestoreVerification)
	}

	startT, err := time.Parse(time.RFC3339Nano, man.CaptureStartUTC)
	if err != nil {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid capture_start_utc", ErrRestoreVerification)
	}
	endT, err := time.Parse(time.RFC3339Nano, man.CaptureEndUTC)
	if err != nil {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid capture_end_utc", ErrRestoreVerification)
	}
	if endT.Before(startT) {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: capture_end_utc before capture_start_utc", ErrRestoreVerification)
	}

	if !validBaseFileName(man.SnapshotFile) {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid snapshot file name", ErrRestoreVerification)
	}

	nonceBytes, err := hex.DecodeString(man.NonceHex)
	if err != nil || len(nonceBytes) != 12 {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid nonce", ErrRestoreVerification)
	}
	var nonce [12]byte
	copy(nonce[:], nonceBytes)

	if !isValidSHA256Hex(man.PlaintextSHA256) || !isValidSHA256Hex(man.CiphertextSHA256) {
		return BackupManifest{}, zeroNonce, fmt.Errorf("%w: invalid checksum fields", ErrRestoreVerification)
	}

	return man, nonce, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validBaseFileName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\") || strings.ContainsRune(name, os.PathSeparator) || strings.ContainsRune(name, 0) {
		return false
	}
	return filepath.Base(name) == name && filepath.Clean(name) == name
}

func ensurePrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return errors.New("path must be a non-symlink directory")
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return errors.New("directory permissions must be 0700")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return checkPrivateDirLstat(dir)
}

func ensureCleanRestoreDir(dir, dbFile string) error {
	if err := ensurePrivateDir(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrBackupInvalidConfig, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%w: read target dir: %v", ErrRestoreVerification, err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == dbFile ||
			name == dbFile+"-wal" ||
			name == dbFile+"-shm" ||
			name == dbFile+"-journal" ||
			name == dbFile+".lock" ||
			strings.HasSuffix(name, ".db") ||
			strings.HasSuffix(name, "-wal") ||
			strings.HasSuffix(name, "-shm") ||
			strings.HasSuffix(name, "-journal") ||
			strings.HasSuffix(name, ".lock") {
			return ErrRestoreTargetNotEmpty
		}
	}
	return nil
}

func sanitizeBackupName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(name) && i < 64; i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func writePrivateSynced(path string, data []byte) error {
	f, _, err := openNoFollow(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func fsyncFile(path string) error {
	f, _, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func fsyncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// ParseBackupKeyFile reads a private 0600/0400 non-symlink regular key file
// containing either 64 hex characters (with optional surrounding whitespace)
// or 32 raw bytes.
func ParseBackupKeyFile(path string) ([]byte, error) {
	f, fi, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("key file must be a regular non-symlink file: %w", err)
	}
	defer f.Close()
	if fi.Mode().Perm()&0o177 != 0 {
		return nil, errors.New("key file permissions must be 0600 or 0400 (no execute/group/other bits)")
	}
	if fi.Size() > 256 {
		return nil, errors.New("key file too large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return nil, err
	}
	if len(raw) > 256 {
		return nil, errors.New("key file too large")
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 64 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	if len(raw) == 32 {
		return raw, nil
	}
	return nil, errors.New("key file must contain 32 raw bytes or 64 hex characters")
}
