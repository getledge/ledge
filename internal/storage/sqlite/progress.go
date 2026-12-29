package sqlite

/*
#include <stddef.h>
#include <stdint.h>

typedef struct sqlite3 sqlite3;

int sqlite3_progress_handler(sqlite3 *db, int n, int (*cb)(void *), void *p);

extern int ledgeProgressCallback(void *p);

static void ledgeSetProgress(sqlite3 *db, int n, uintptr_t handle) {
	sqlite3_progress_handler(db, n, ledgeProgressCallback, (void *)handle);
}

static void ledgeClearProgress(sqlite3 *db) {
	sqlite3_progress_handler(db, 0, NULL, NULL);
}
*/
import "C"

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/mattn/go-sqlite3"
)

// vmStepBudget is the provisional per-statement VM-step cap. Do not raise it
// to make a query pass. vmStepInterval is the progress-handler period; the
// counter reaches the budget on an exact multiple.
const (
	vmStepBudget   int64 = 100_000
	vmStepInterval int32 = 1000
	maxReaders           = 4
)

const sqliteDriver = "ledge-sqlite"

func init() {
	sql.Register(sqliteDriver, &sqlite3.SQLiteDriver{
		ConnectHook: installProgress,
	})
}

// progressBudget counts VM opcodes for one connection. limit 0 disarms it.
type progressBudget struct {
	steps atomic.Int64
	limit atomic.Int64
	hit   atomic.Bool
}

func (b *progressBudget) arm(limit int64) {
	b.hit.Store(false)
	b.steps.Store(0)
	b.limit.Store(limit)
}

func (b *progressBudget) disarm() {
	b.limit.Store(0)
}

func (b *progressBudget) tripped() bool {
	return b.hit.Load()
}

func (b *progressBudget) stepCount() int64 {
	return b.steps.Load()
}

var (
	budgetSeq   atomic.Uint64
	budgetByID  atomic.Pointer[budgetTable]
	budgetByPtr atomic.Pointer[budgetTable]
)

// budgetTable is a copy-on-write map so the progress callback does not take a lock.
type budgetTable struct {
	m map[uintptr]*progressBudget
}

func loadTable(p *atomic.Pointer[budgetTable]) map[uintptr]*progressBudget {
	t := p.Load()
	if t == nil {
		return nil
	}
	return t.m
}

func storeBudget(p *atomic.Pointer[budgetTable], key uintptr, b *progressBudget) {
	for {
		old := p.Load()
		next := map[uintptr]*progressBudget{}
		if old != nil {
			for k, v := range old.m {
				next[k] = v
			}
		}
		next[key] = b
		if p.CompareAndSwap(old, &budgetTable{m: next}) {
			return
		}
	}
}

func deleteBudget(p *atomic.Pointer[budgetTable], key uintptr, expected *progressBudget) {
	for {
		old := p.Load()
		if old == nil {
			return
		}
		cur, ok := old.m[key]
		if !ok || (expected != nil && cur != expected) {
			return
		}
		next := make(map[uintptr]*progressBudget, len(old.m)-1)
		for k, v := range old.m {
			if k != key {
				next[k] = v
			}
		}
		if p.CompareAndSwap(old, &budgetTable{m: next}) {
			return
		}
	}
}

func budgetTableSizes() (byID, byPtr int) {
	return len(loadTable(&budgetByID)), len(loadTable(&budgetByPtr))
}

type progressEntry struct {
	id     uintptr
	ptr    uintptr
	conn   *sqlite3.SQLiteConn
	budget *progressBudget
}

// progressTracker records every SQLite connection opened for a Store so
// Store.Close can disarm progress handlers and purge budgetByID / budgetByPtr.
type progressTracker struct {
	mu      sync.Mutex
	entries []progressEntry
}

func newProgressTracker() *progressTracker {
	return &progressTracker{}
}

type progressConnector struct {
	dsn    string
	driver *sqlite3.SQLiteDriver
}

func (c *progressConnector) Connect(_ context.Context) (driver.Conn, error) {
	return c.driver.Open(c.dsn)
}

func (c *progressConnector) Driver() driver.Driver {
	return c.driver
}

func (t *progressTracker) connector(dsn string) driver.Connector {
	return &progressConnector{
		dsn: dsn,
		driver: &sqlite3.SQLiteDriver{
			ConnectHook: t.install,
		},
	}
}

func (t *progressTracker) install(c *sqlite3.SQLiteConn) error {
	id, ptr, b, err := installProgressEntry(c)
	if err != nil {
		return err
	}
	t.mu.Lock()
	// Prune any previously closed connections whose underlying C handle is nil.
	kept := t.entries[:0]
	var stale []progressEntry
	for _, e := range t.entries {
		if sqliteDBPtr(e.conn) == nil {
			stale = append(stale, e)
			continue
		}
		kept = append(kept, e)
	}
	t.entries = append(kept, progressEntry{
		id:     id,
		ptr:    ptr,
		conn:   c,
		budget: b,
	})
	t.mu.Unlock()

	for _, e := range stale {
		e.budget.disarm()
		deleteBudget(&budgetByID, e.id, e.budget)
		deleteBudget(&budgetByPtr, e.ptr, e.budget)
	}
	return nil
}

// disarmAll disarms SQLite progress handlers on still-open connections before
// sql.DB.Close frees their underlying sqlite3* handles.
func (t *progressTracker) disarmAll() {
	t.mu.Lock()
	entries := append([]progressEntry(nil), t.entries...)
	t.mu.Unlock()

	for _, e := range entries {
		e.budget.disarm()
		if curPtr := sqliteDBPtr(e.conn); curPtr != nil && uintptr(curPtr) == e.ptr {
			C.ledgeClearProgress((*C.sqlite3)(curPtr))
		}
	}
}

// purgeAll deletes every tracked connection's entries from budgetByID and
// budgetByPtr after sql.DB.Close has finished closing all connections.
func (t *progressTracker) purgeAll() {
	t.mu.Lock()
	entries := t.entries
	t.entries = nil
	t.mu.Unlock()

	for _, e := range entries {
		e.budget.disarm()
		deleteBudget(&budgetByID, e.id, e.budget)
		deleteBudget(&budgetByPtr, e.ptr, e.budget)
	}
}

//export ledgeProgressCallback
func ledgeProgressCallback(p unsafe.Pointer) C.int {
	id := uintptr(p)
	m := loadTable(&budgetByID)
	b := m[id]
	if b == nil {
		return 0
	}
	limit := b.limit.Load()
	if limit <= 0 {
		return 0
	}
	n := b.steps.Add(int64(vmStepInterval))
	if n >= limit {
		b.hit.Store(true)
		return 1
	}
	return 0
}

func installProgressEntry(c *sqlite3.SQLiteConn) (uintptr, uintptr, *progressBudget, error) {
	ptr := sqliteDBPtr(c)
	if ptr == nil {
		return 0, 0, nil, ErrOpen
	}
	id := uintptr(budgetSeq.Add(1))
	b := &progressBudget{}
	storeBudget(&budgetByID, id, b)
	storeBudget(&budgetByPtr, uintptr(ptr), b)
	C.ledgeSetProgress((*C.sqlite3)(ptr), C.int(vmStepInterval), C.uintptr_t(id))
	return id, uintptr(ptr), b, nil
}

func installProgress(c *sqlite3.SQLiteConn) error {
	_, _, _, err := installProgressEntry(c)
	return err
}

// sqliteDBPtr reads the driver's unexported db field. If a future
// mattn/go-sqlite3 renames or retypes it, this returns nil and Open fails
// closed instead of running without a VM-step budget. Keep the module pin.
func sqliteDBPtr(c *sqlite3.SQLiteConn) unsafe.Pointer {
	v := reflect.ValueOf(c).Elem().FieldByName("db")
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return nil
	}
	return v.UnsafePointer()
}

func budgetFor(c *sqlite3.SQLiteConn) *progressBudget {
	ptr := sqliteDBPtr(c)
	if ptr == nil {
		return nil
	}
	m := loadTable(&budgetByPtr)
	return m[uintptr(ptr)]
}
