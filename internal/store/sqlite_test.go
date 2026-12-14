package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nullpaste/internal/model"
)

func newStore(t *testing.T) *SQLite {
	t.Helper()
	s, err := New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newPaste(id string, burn bool, expires time.Time) *model.Paste {
	return &model.Paste{
		ID:        id,
		Blob:      []byte("ciphertext-" + id),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expires,
		Burn:      burn,
	}
}

func TestPragmasApplied(t *testing.T) {
	s := newStore(t)
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Errorf("journal_mode = %q, want wal", mode)
	}
	var timeout int
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&timeout); err != nil {
		t.Fatal(err)
	}
	if timeout != 5000 {
		t.Errorf("busy_timeout = %d, want 5000", timeout)
	}
	var secureDelete int
	if err := s.db.QueryRow(`PRAGMA secure_delete`).Scan(&secureDelete); err != nil {
		t.Fatal(err)
	}
	if secureDelete != 1 {
		t.Errorf("secure_delete = %d, want 1", secureDelete)
	}
}

func TestCreateGetRoundTrip(t *testing.T) {
	s := newStore(t)
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	p := newPaste("a", false, exp)
	if _, err := s.Create(p, 0); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("a")
	if err != nil || got == nil {
		t.Fatalf("Get = %v, %v", got, err)
	}
	if string(got.Blob) != "ciphertext-a" || !got.ExpiresAt.Equal(exp) {
		t.Errorf("unexpected paste: %+v", got)
	}
}

func TestGetMissingReturnsNil(t *testing.T) {
	s := newStore(t)
	got, err := s.Get("nope")
	if err != nil || got != nil {
		t.Fatalf("Get = %v, %v; want nil, nil", got, err)
	}
}

func TestZeroExpiryStoredAsNever(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("n", false, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	n, err := s.Sweep(time.Now().Add(100 * 365 * 24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("Sweep removed %d never-expiring pastes", n)
	}
}

func TestDeleteTokenValid(t *testing.T) {
	s := newStore(t)
	tok, err := s.Create(newPaste("d", false, time.Time{}), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !s.DeleteTokenValid("d", tok) {
		t.Error("valid token rejected")
	}
	for name, bad := range map[string]string{
		"wrong":     "AAAA",
		"not-b64":   "!!!",
		"empty":     "",
		"truncated": tok[:len(tok)-2],
	} {
		if s.DeleteTokenValid("d", bad) {
			t.Errorf("%s token accepted", name)
		}
	}
	if s.DeleteTokenValid("other", tok) {
		t.Error("token accepted for a different paste id")
	}
}

func TestSweepRemovesOnlyExpired(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	for id, exp := range map[string]time.Time{
		"old":   now.Add(-time.Minute),
		"fresh": now.Add(time.Hour),
		"never": {},
	} {
		if _, err := s.Create(newPaste(id, false, exp), 0); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.Sweep(now)
	if err != nil || n != 1 {
		t.Fatalf("Sweep = %d, %v; want 1, nil", n, err)
	}
	if p, _ := s.Get("old"); p != nil {
		t.Error("expired paste survived sweep")
	}
	for _, id := range []string{"fresh", "never"} {
		if p, _ := s.Get(id); p == nil {
			t.Errorf("%s was swept", id)
		}
	}
}

func TestBurnIsAtomicUnderConcurrency(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("b", true, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	const workers = 64
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			won, err := s.Burn("b")
			if err != nil {
				t.Errorf("Burn: %v", err)
				return
			}
			if won {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("%d callers won the burn, want exactly 1", got)
	}
}

func TestBurnDiscardsCiphertext(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("b", true, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	if won, err := s.Burn("b"); err != nil || !won {
		t.Fatalf("Burn = %v, %v", won, err)
	}
	p, err := s.Get("b")
	if err != nil || p == nil {
		t.Fatalf("Get = %v, %v", p, err)
	}
	if !p.Burned || len(p.Blob) != 0 {
		t.Errorf("burned=%v blob=%q; want burned with empty blob", p.Burned, p.Blob)
	}
	if won, _ := s.Burn("b"); won {
		t.Error("second Burn succeeded")
	}
}

func TestBurnIgnoresNonBurnPastes(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("p", false, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	if won, err := s.Burn("p"); err != nil || won {
		t.Fatalf("Burn on non-burn paste = %v, %v; want false, nil", won, err)
	}
	if p, _ := s.Get("p"); p == nil || len(p.Blob) == 0 {
		t.Error("non-burn paste was damaged")
	}
}

func TestSweepClearsLeftoverBurnedBlobs(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("b", true, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	// crash between claim and wipe
	if _, err := s.db.Exec(`UPDATE pastes SET burned = 1 WHERE id = 'b'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(time.Now()); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Get("b")
	if p == nil || len(p.Blob) != 0 {
		t.Errorf("blob not cleared by sweep: %+v", p)
	}
}

func TestReopenKeepsDataAndMigrationIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "re.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(newPaste("k", false, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = New(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s.Close() }()
	if p, _ := s.Get("k"); p == nil {
		t.Error("data lost across reopen")
	}
}

func sizedPaste(id string, size int, burn bool) *model.Paste {
	return &model.Paste{ID: id, Blob: make([]byte, size), CreatedAt: time.Now().UTC(), Burn: burn}
}

func TestCreateRespectsStorageLimit(t *testing.T) {
	s := newStore(t)
	for _, id := range []string{"a", "b"} {
		if _, err := s.Create(sizedPaste(id, 100, false), 250); err != nil {
			t.Fatalf("Create(%s): %v", id, err)
		}
	}
	if _, err := s.Create(sizedPaste("c", 100, false), 250); !errors.Is(err, ErrStorageFull) {
		t.Fatalf("third Create: err = %v, want ErrStorageFull", err)
	}
	if p, _ := s.Get("c"); p != nil {
		t.Error("rejected paste was stored")
	}
	if _, err := s.Create(sizedPaste("d", 50, false), 250); err != nil {
		t.Errorf("paste that fits the remaining space: %v", err)
	}
	if _, err := s.Create(sizedPaste("e", 1000, false), 0); err != nil {
		t.Errorf("limit 0 should mean no limit: %v", err)
	}
}

func TestBurnedPastesDoNotCountTowardsStorageLimit(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(sizedPaste("b", 100, true), 150); err != nil {
		t.Fatal(err)
	}
	if won, err := s.Burn("b"); !won || err != nil {
		t.Fatalf("Burn = %v, %v", won, err)
	}
	if _, err := s.Create(sizedPaste("n", 100, false), 150); err != nil {
		t.Errorf("space of a burned paste was not freed: %v", err)
	}
}

func TestStorageLimitHoldsUnderConcurrentCreates(t *testing.T) {
	s := newStore(t)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Create(sizedPaste(fmt.Sprint(i), 100, false), 1000); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrStorageFull) {
				t.Errorf("Create: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := ok.Load(); n != 10 {
		t.Errorf("%d pastes stored, want 10", n)
	}
}

func TestBurnedPastesAreSweptAfterRetention(t *testing.T) {
	for name, expires := range map[string]time.Time{
		"never":     {},
		"in a week": time.Now().Add(7 * 24 * time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			if _, err := s.Create(newPaste("b", true, expires), 0); err != nil {
				t.Fatal(err)
			}
			if won, err := s.Burn("b"); err != nil || !won {
				t.Fatalf("Burn = %v, %v", won, err)
			}
			// readers who come back soon still learn that the paste was burned
			if _, err := s.Sweep(time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if p, _ := s.Get("b"); p == nil || !p.Burned {
				t.Fatalf("burned paste gone after an hour: %+v", p)
			}
			if _, err := s.Sweep(time.Now().Add(burnedRetention + time.Minute)); err != nil {
				t.Fatal(err)
			}
			if p, _ := s.Get("b"); p != nil {
				t.Errorf("burned paste still stored after %v: %+v", burnedRetention, p)
			}
		})
	}
}

func TestSweepExpiresBurnedRowsWithoutRetention(t *testing.T) {
	s := newStore(t)
	if _, err := s.Create(newPaste("b", true, time.Time{}), 0); err != nil {
		t.Fatal(err)
	}
	// burned by an older version, which never set an expiry
	if _, err := s.db.Exec(`UPDATE pastes SET burned = 1, blob = x'' WHERE id = 'b'`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.Sweep(now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(now.Add(burnedRetention + time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Get("b"); p != nil {
		t.Errorf("old burned paste never swept: %+v", p)
	}
}

func TestSweepDoesNotDependOnTheTimeZone(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	if _, err := s.Create(newPaste("p", false, now.Add(time.Hour)), 0); err != nil {
		t.Fatal(err)
	}
	ahead := time.FixedZone("UTC+3", 3*60*60)
	behind := time.FixedZone("UTC-5", -5*60*60)

	if n, err := s.Sweep(now.In(ahead)); err != nil || n != 0 {
		t.Fatalf("Sweep at the same instant in UTC+3 = %d, %v; want 0, nil", n, err)
	}
	if n, err := s.Sweep(now.Add(2 * time.Hour).In(behind)); err != nil || n != 1 {
		t.Fatalf("Sweep two hours later in UTC-5 = %d, %v; want 1, nil", n, err)
	}
}
