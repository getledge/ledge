package sqlite

import (
	"context"
	"database/sql"
	"fmt"
)

// RuntimeProbe holds safe, non-secret SQLite runtime capability metadata
// verified against an in-memory database without creating files on disk.
type RuntimeProbe struct {
	SQLiteVersion  string
	SQLiteSourceID string
	FTS5Enabled    bool
	JSONEnabled    bool
}

// ProbeRuntime opens an in-memory SQLite connection and verifies the required
// bundled SQLite version (3.54.1), FTS5 functionality, and JSON1 type semantics.
func ProbeRuntime(ctx context.Context) (RuntimeProbe, error) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: open memory db: %v", ErrProbe, err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var out RuntimeProbe
	if err := db.QueryRowContext(ctx, "SELECT sqlite_version(), sqlite_source_id()").Scan(&out.SQLiteVersion, &out.SQLiteSourceID); err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: version query: %v", ErrProbe, err)
	}
	if out.SQLiteVersion != "3.54.1" {
		return RuntimeProbe{}, fmt.Errorf("%w: expected 3.54.1 got %s", ErrProbe, out.SQLiteVersion)
	}

	var fts5 int
	if err := db.QueryRowContext(ctx, "SELECT sqlite_compileoption_used('ENABLE_FTS5')").Scan(&fts5); err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: fts5 option: %v", ErrProbe, err)
	}
	if fts5 != 1 {
		return RuntimeProbe{}, fmt.Errorf("%w: FTS5 not compiled", ErrProbe)
	}
	if _, err := db.ExecContext(ctx, `CREATE VIRTUAL TABLE _probe_fts USING fts5(m, tokenize='unicode61 remove_diacritics 1')`); err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: fts5 create: %v", ErrProbe, err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO _probe_fts(m) VALUES('probe ok')`); err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: fts5 insert: %v", ErrProbe, err)
	}
	var ftsHits int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM _probe_fts WHERE _probe_fts MATCH '"probe"'`).Scan(&ftsHits); err != nil || ftsHits != 1 {
		return RuntimeProbe{}, fmt.Errorf("%w: fts5 match: hits=%d err=%v", ErrProbe, ftsHits, err)
	}
	out.FTS5Enabled = true

	var jt string
	var jv int
	if err := db.QueryRowContext(ctx, `SELECT json_type('1.0'), json_valid('{"ok":true}')`).Scan(&jt, &jv); err != nil {
		return RuntimeProbe{}, fmt.Errorf("%w: json probe: %v", ErrProbe, err)
	}
	if jt != "real" || jv != 1 {
		return RuntimeProbe{}, fmt.Errorf("%w: json probe unexpected type=%q valid=%d", ErrProbe, jt, jv)
	}
	out.JSONEnabled = true

	return out, nil
}

func (s *Store) Probe(ctx context.Context) error {
	_, err := s.Report(ctx)
	return err
}

func (s *Store) Report(ctx context.Context) (map[string]string, error) {
	if s.writer == nil || s.reader == nil {
		return nil, ErrProbe
	}
	out := make(map[string]string)
	var ver, srcID string
	if err := s.writer.QueryRowContext(ctx, "SELECT sqlite_version(), sqlite_source_id()").Scan(&ver, &srcID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProbe, err)
	}
	if ver != "3.54.1" {
		return nil, fmt.Errorf("%w: expected 3.54.1 got %s", ErrProbe, ver)
	}
	out["sqlite_version"] = ver
	out["sqlite_source_id"] = srcID

	var opts string
	if err := s.writer.QueryRowContext(ctx, "SELECT group_concat(compile_options, ',') FROM pragma_compile_options()").Scan(&opts); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProbe, err)
	}
	out["compile_options"] = opts

	var fts5 int
	if err := s.writer.QueryRowContext(ctx, "SELECT sqlite_compileoption_used('ENABLE_FTS5')").Scan(&fts5); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProbe, err)
	}
	if fts5 != 1 {
		return nil, fmt.Errorf("%w: FTS5 not compiled", ErrProbe)
	}
	out["fts5"] = fmt.Sprintf("%d", fts5)

	var jt string
	if err := s.writer.QueryRowContext(ctx, "SELECT json_type('1.0')").Scan(&jt); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProbe, err)
	}
	if jt != "real" {
		return nil, fmt.Errorf("%w: json_type(1.0) expected real got %s", ErrProbe, jt)
	}
	out["json_type_1_0"] = jt

	w, err := checkPragmas(ctx, s.writer, false)
	if err != nil {
		return nil, err
	}
	for k, v := range w {
		out["writer_"+k] = v
	}
	r, err := checkPragmas(ctx, s.reader, true)
	if err != nil {
		return nil, err
	}
	for k, v := range r {
		out["reader_"+k] = v
	}
	return out, nil
}
