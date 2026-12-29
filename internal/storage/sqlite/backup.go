package sqlite

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	backupManifestVersion = 1
	backupCipherName      = "AES-256-GCM"
	defaultBackupPages    = 64
	defaultBackupSleep    = 5 * time.Millisecond
	defaultBackupTimeout  = 5 * time.Minute
	defaultBackupBusyMax  = 20
	defaultBackupMaxAge   = 2 * time.Hour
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
// encrypts with AES-256-GCM, and publishes snapshot + manifest atomically.
// At most one backup may run concurrently; failures delete temp files, retain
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
// Concurrency across CLI processes is capped at 1 via a private lock file in DestDir.
func OnlineBackupFile(ctx context.Context, dbPath string, cfg BackupConfig) (BackupManifest, error) {
	if dbPath == "" || cfg.DestDir == "" {
		return BackupManifest{}, ErrBackupInvalidConfig
	}
	if err := ensurePrivateDir(cfg.DestDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: dest dir: %v", ErrBackupInvalidConfig, err)
	}
	lockPath := filepath.Join(cfg.DestDir, ".backup.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: backup lock: %v", ErrBackupFailed, err)
	}
	defer lf.Close()
	_ = os.Chmod(lockPath, 0o600)
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return BackupManifest{}, ErrBackupInProgress
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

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

	if err := ensurePrivateDir(cfg.DestDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: dest dir: %v", ErrBackupInvalidConfig, err)
	}
	if err := ensurePrivateDir(cfg.StagingDir); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: staging dir: %v", ErrBackupInvalidConfig, err)
	}

	absSrc, err := filepath.Abs(dbPath)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: source path: %v", ErrBackupInvalidConfig, err)
	}
	if fi, err := os.Lstat(absSrc); err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return BackupManifest{}, fmt.Errorf("%w: source db invalid", ErrBackupInvalidConfig)
	}

	backupCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	var randSuffix [8]byte
	if _, err := rand.Read(randSuffix[:]); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: rand: %v", ErrBackupFailed, err)
	}
	suffixHex := hex.EncodeToString(randSuffix[:])

	tmpDBPath := filepath.Join(cfg.StagingDir, ".backup-tmp-"+suffixHex+".db")
	tmpEncPath := filepath.Join(cfg.StagingDir, ".backup-tmp-"+suffixHex+".enc")
	tmpManPath := filepath.Join(cfg.StagingDir, ".backup-tmp-"+suffixHex+".manifest.json")

	cleanupTemps := func() {
		for _, p := range []string{
			tmpDBPath, tmpDBPath + "-wal", tmpDBPath + "-shm",
			tmpEncPath, tmpManPath,
		} {
			_ = os.Remove(p)
		}
	}
	published := false
	defer func() {
		// Always remove the plaintext staging DB and any unpromoted temps.
		for _, p := range []string{tmpDBPath, tmpDBPath + "-wal", tmpDBPath + "-shm"} {
			_ = os.Remove(p)
		}
		if !published {
			cleanupTemps()
		}
	}()

	// Pre-create temp DB file with 0600 permissions.
	tf, err := os.OpenFile(tmpDBPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: create staging db: %v", ErrBackupFailed, err)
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

	plaintext, err := os.ReadFile(tmpDBPath)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: read verified snapshot: %v", ErrBackupFailed, err)
	}
	plainSum := sha256.Sum256(plaintext)
	plainSHA := hex.EncodeToString(plainSum[:])

	baseName := sanitizeBackupName(cfg.BackupName)
	if baseName == "" {
		baseName = fmt.Sprintf("ledge-backup-%s-%s", captureStart.Format("20060102T150405Z"), suffixHex[:8])
	}
	snapFile := baseName + ".enc"
	manFile := baseName + ".manifest.json"

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: nonce: %v", ErrBackupFailed, err)
	}

	manifest := BackupManifest{
		Version:         backupManifestVersion,
		CaptureStartUTC: captureStart.Format(time.RFC3339Nano),
		CaptureEndUTC:   captureEnd.Format(time.RFC3339Nano),
		SchemaVersion:   schemaVer,
		Sentinels:       sentinels,
		Watermark:       sentinels.Watermark,
		PlaintextBytes:  int64(len(plaintext)),
		PlaintextSHA256: plainSHA,
		Encrypted:       true,
		Cipher:          backupCipherName,
		NonceHex:        hex.EncodeToString(nonce[:]),
		SnapshotFile:    snapFile,
		ManifestFile:    manFile,
		Restarts:        restarts,
	}

	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: cipher: %v", ErrBackupFailed, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: gcm: %v", ErrBackupFailed, err)
	}
	aad := manifestAAD(manifest)
	ciphertext := gcm.Seal(nil, nonce[:], plaintext, aad)
	cipherSum := sha256.Sum256(ciphertext)
	manifest.CiphertextBytes = int64(len(ciphertext))
	manifest.CiphertextSHA256 = hex.EncodeToString(cipherSum[:])

	manJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, fmt.Errorf("%w: marshal manifest: %v", ErrBackupFailed, err)
	}
	manJSON = append(manJSON, '\n')

	if err := writePrivateSynced(tmpEncPath, ciphertext); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: write ciphertext: %v", ErrBackupFailed, err)
	}
	if err := writePrivateSynced(tmpManPath, manJSON); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: write manifest: %v", ErrBackupFailed, err)
	}

	finalSnapPath := filepath.Join(cfg.DestDir, snapFile)
	finalManPath := filepath.Join(cfg.DestDir, manFile)
	if err := os.Rename(tmpEncPath, finalSnapPath); err != nil {
		return BackupManifest{}, fmt.Errorf("%w: publish ciphertext: %v", ErrBackupFailed, err)
	}
	if err := os.Rename(tmpManPath, finalManPath); err != nil {
		_ = os.Remove(finalSnapPath)
		return BackupManifest{}, fmt.Errorf("%w: publish manifest: %v", ErrBackupFailed, err)
	}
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
				if prevRemaining >= 0 && rem > prevRemaining {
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
	return s, nil
}

// RestoreFromBackup verifies the manifest and checksums, decrypts the snapshot
// offline into a clean isolated 0700 directory (refusing any directory with an
// existing DB or WAL/SHM/lock sidecars), validates integrity/FK/FTS/sentinels,
// initializes expected PRAGMAs, rotates cursor_epoch to invalidate all
// pre-restore cursors, and enforces 0600 permissions.
func RestoreFromBackup(ctx context.Context, cfg RestoreConfig) (RestoreReport, error) {
	if cfg.ManifestPath == "" || cfg.TargetDir == "" || len(cfg.Key) != 32 {
		return RestoreReport{}, ErrBackupInvalidConfig
	}
	if cfg.DBFileName == "" {
		cfg.DBFileName = "ledge.db"
	}
	if strings.ContainsRune(cfg.DBFileName, os.PathSeparator) || strings.Contains(cfg.DBFileName, "..") {
		return RestoreReport{}, ErrBackupInvalidConfig
	}

	absTarget, err := filepath.Abs(cfg.TargetDir)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: target dir: %v", ErrBackupInvalidConfig, err)
	}
	if err := ensureCleanRestoreDir(absTarget, cfg.DBFileName); err != nil {
		return RestoreReport{}, err
	}

	// Load and validate manifest.
	rawMan, err := os.ReadFile(cfg.ManifestPath)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: read manifest: %v", ErrRestoreVerification, err)
	}
	var man BackupManifest
	dec := json.NewDecoder(strings.NewReader(string(rawMan)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&man); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: parse manifest: %v", ErrRestoreVerification, err)
	}
	if man.Version != backupManifestVersion || !man.Encrypted || man.Cipher != backupCipherName {
		return RestoreReport{}, fmt.Errorf("%w: unsupported manifest format", ErrRestoreVerification)
	}
	nonce, err := hex.DecodeString(man.NonceHex)
	if err != nil || len(nonce) != 12 {
		return RestoreReport{}, fmt.Errorf("%w: invalid nonce", ErrRestoreVerification)
	}
	if len(man.PlaintextSHA256) != 64 || len(man.CiphertextSHA256) != 64 {
		return RestoreReport{}, fmt.Errorf("%w: invalid checksum fields", ErrRestoreVerification)
	}

	snapPath := cfg.SnapshotPath
	if snapPath == "" {
		if man.SnapshotFile == "" || strings.ContainsRune(man.SnapshotFile, os.PathSeparator) || strings.Contains(man.SnapshotFile, "..") {
			return RestoreReport{}, fmt.Errorf("%w: invalid snapshot file name", ErrRestoreVerification)
		}
		snapPath = filepath.Join(filepath.Dir(cfg.ManifestPath), man.SnapshotFile)
	}

	ciphertext, err := os.ReadFile(snapPath)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: read snapshot: %v", ErrRestoreVerification, err)
	}
	cipherSum := sha256.Sum256(ciphertext)
	gotCipherSHA := hex.EncodeToString(cipherSum[:])
	if subtle.ConstantTimeCompare([]byte(gotCipherSHA), []byte(man.CiphertextSHA256)) != 1 {
		return RestoreReport{}, fmt.Errorf("%w: ciphertext checksum mismatch", ErrRestoreVerification)
	}

	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: cipher: %v", ErrRestoreVerification, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: gcm: %v", ErrRestoreVerification, err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, manifestAAD(man))
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: decrypt/authenticate failed: %v", ErrRestoreVerification, err)
	}
	plainSum := sha256.Sum256(plaintext)
	gotPlainSHA := hex.EncodeToString(plainSum[:])
	if subtle.ConstantTimeCompare([]byte(gotPlainSHA), []byte(man.PlaintextSHA256)) != 1 {
		return RestoreReport{}, fmt.Errorf("%w: plaintext checksum mismatch", ErrRestoreVerification)
	}

	targetDBPath := filepath.Join(absTarget, cfg.DBFileName)
	tmpRestorePath := filepath.Join(absTarget, ".restore-tmp-"+cfg.DBFileName)

	restoredOK := false
	defer func() {
		_ = os.Remove(tmpRestorePath)
		if !restoredOK {
			for _, p := range []string{targetDBPath, targetDBPath + "-wal", targetDBPath + "-shm", targetDBPath + ".lock"} {
				_ = os.Remove(p)
			}
		}
	}()

	if err := writePrivateSynced(tmpRestorePath, plaintext); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: write restored db: %v", ErrRestoreVerification, err)
	}
	if err := os.Rename(tmpRestorePath, targetDBPath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: place restored db: %v", ErrRestoreVerification, err)
	}
	if err := fsyncDir(absTarget); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: fsync target dir: %v", ErrRestoreVerification, err)
	}

	// Open with Store.Open to initialize/verify all PRAGMAs, SQLite version, FTS5/JSON, and 0600 perms.
	store, err := Open(targetDBPath)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: open restored db: %v", ErrRestoreVerification, err)
	}
	defer store.Close()

	// Verify integrity, FK, and FTS5 external-content consistency.
	integ, err := store.VerifyFTSIntegrity(ctx)
	if err != nil {
		return RestoreReport{}, fmt.Errorf("%w: %v", ErrRestoreVerification, err)
	}

	// Verify schema version and sentinel counts against manifest.
	var schemaVer int
	var gotSentinels BackupSentinels
	var oldEpoch string
	if err := store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		if err := store.writer.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schemaVer); err != nil {
			return err
		}
		var qErr error
		gotSentinels, qErr = querySentinels(ctx, store.writer)
		if qErr != nil {
			return qErr
		}
		return store.writer.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='cursor_epoch'`).Scan(&oldEpoch)
	}); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: inspect restored state: %v", ErrRestoreVerification, err)
	}

	if schemaVer != man.SchemaVersion || gotSentinels != man.Sentinels || gotSentinels.Watermark != man.Watermark {
		return RestoreReport{}, fmt.Errorf("%w: sentinel mismatch (got %+v schema=%d, want %+v schema=%d)",
			ErrRestoreVerification, gotSentinels, schemaVer, man.Sentinels, man.SchemaVersion)
	}

	// Rotate cursor_epoch so all pre-restore cursors are explicitly invalidated.
	if err := store.RotateCursorEpoch(ctx); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: rotate cursor_epoch: %v", ErrRestoreVerification, err)
	}
	var newEpoch string
	if err := store.SubmitMaintenance(ctx, 1, func(ctx context.Context) error {
		return store.writer.QueryRowContext(ctx, `SELECT value FROM metadata WHERE key='cursor_epoch'`).Scan(&newEpoch)
	}); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: read new cursor_epoch: %v", ErrRestoreVerification, err)
	}
	if newEpoch == "" || newEpoch == oldEpoch {
		return RestoreReport{}, fmt.Errorf("%w: cursor_epoch did not advance", ErrRestoreVerification)
	}

	// Flush WAL cleanly and enforce 0600 permissions before closing.
	if _, err := store.CheckpointOnce(ctx); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: checkpoint restored db: %v", ErrRestoreVerification, err)
	}
	if err := enforceSidecarPerms(targetDBPath); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: perms: %v", ErrRestoreVerification, err)
	}
	if err := store.Close(); err != nil {
		return RestoreReport{}, fmt.Errorf("%w: close restored db: %v", ErrRestoreVerification, err)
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

func manifestAAD(m BackupManifest) []byte {
	return []byte(fmt.Sprintf(
		"ledge-backup-v%d|schema=%d|start=%s|end=%s|plain_sha256=%s|plain_bytes=%d|wm=%d|logs=%d|receipts=%d|sources=%d|memberships=%d|snap=%s",
		m.Version, m.SchemaVersion, m.CaptureStartUTC, m.CaptureEndUTC,
		m.PlaintextSHA256, m.PlaintextBytes,
		m.Watermark, m.Sentinels.Logs, m.Sentinels.Receipts, m.Sentinels.Sources, m.Sentinels.Memberships,
		m.SnapshotFile,
	))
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
	return os.MkdirAll(dir, 0o700)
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
			name == dbFile+".lock" ||
			strings.HasSuffix(name, ".db") ||
			strings.HasSuffix(name, "-wal") ||
			strings.HasSuffix(name, "-shm") ||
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
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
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
	f, err := os.Open(path)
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
	d, err := os.Open(dir)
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

// ParseBackupKeyFile reads a private 0600 key file containing either 64 hex
// characters (with optional surrounding whitespace) or 32 raw bytes.
func ParseBackupKeyFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("key file must be a regular non-symlink file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("key file permissions must be 0600")
	}
	if fi.Size() > 256 {
		return nil, errors.New("key file too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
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
