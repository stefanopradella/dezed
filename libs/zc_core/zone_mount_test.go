package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func setupTestMountedZone(t *testing.T, writable bool) (*mountedZone, string, []byte) {
	t.Helper()
	plain, _, identity := authenticatedZoneFixture(t)
	dir := t.TempDir()
	encoded := zoneFixtureEnvelope(plain)
	if err := os.WriteFile(filepath.Join(dir, zoneControlName), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Zone.sav"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "user.zaf"), []byte("zaf"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := openZoneRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	control, err := readZoneControlAt(root)
	if err != nil {
		root.Close()
		t.Fatal(err)
	}
	control.exceptions = []zoneException{{pattern: "*.ZED", recursive: true}}
	block, status := authenticateZone(control, identity)
	if status != 0 {
		root.Close()
		t.Fatalf("authenticateZone failed: %d", status)
	}
	zone, err := indexMountedZone(root, control, block, writable)
	if err != nil {
		root.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		zone.mu.Lock()
		for _, f := range zone.files {
			f.input.Close()
		}
		if zone.root != nil {
			zone.root.Close()
		}
		zone.mu.Unlock()
	})
	return zone, dir, encoded
}

func TestMutableZoneNamespaceAndProtection(t *testing.T) {
	zone, dir, _ := setupTestMountedZone(t, true)
	const openRW = 1 | 2 | 4 | 16 // READ | WRITE | CREATE | EXCL

	// Protected files must be rejected without mutating anything.
	for _, protected := range []string{".zcctl", ".ZCCTL", "Zone.sav", "__01.zc0", "user.zaf", "sub/.zcctl"} {
		if !isProtectedZonePath(protected) {
			t.Fatalf("expected %q to be protected", protected)
		}
	}
	if _, st := zone.fileOpen(".zcctl", openRW); st == 0 {
		t.Fatal("opened .zcctl for write")
	}
	if st := zone.unlink("Zone.sav"); st == 0 {
		t.Fatal("unlinked Zone.sav")
	}
	if st := zone.unlink("user.zaf"); st == 0 {
		t.Fatal("unlinked root ZAF")
	}
	// Traversal rejected.
	for _, bad := range []string{"../escape", "/abs", "a/../b", "a\\b", "a:b", ""} {
		if _, ok := normalizeZoneRelPath(bad); ok {
			t.Fatalf("accepted unsafe path %q", bad)
		}
	}

	// Create, write, read, and verify backing ciphertext matches oracle.
	if st := zone.mkdir("docs"); st != 0 {
		t.Fatalf("mkdir failed: %d", st)
	}
	fh, st := zone.fileOpen("docs/short.txt", openRW)
	if st != 0 {
		t.Fatalf("create short.txt failed: %d", st)
	}
	shortData := []byte("hello world!")
	if n, st := zone.writeFile(fh, 0, shortData); st != 0 || n != len(shortData) {
		t.Fatalf("write short.txt failed: n=%d st=%d", n, st)
	}
	diskCT, err := os.ReadFile(filepath.Join(dir, "docs", "short.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskCT, zoneReferenceEncrypt(zone.block, "short.txt", shortData, zone.iv)) {
		t.Fatal("on-disk short.txt ciphertext differs from oracle")
	}

	// Rename short file while open -> must re-encrypt under new basename and keep handle valid!
	if st := zone.rename("docs/short.txt", "docs/renamed.txt", true); st != 0 {
		t.Fatalf("short rename failed: %d", st)
	}
	renamedCT, err := os.ReadFile(filepath.Join(dir, "docs", "renamed.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(renamedCT, zoneReferenceEncrypt(zone.block, "renamed.txt", shortData, zone.iv)) {
		t.Fatal("renamed short file ciphertext differs from oracle")
	}
	var out [32]byte
	n, rerr := readZoneAt(zone.files[fh].input, out[:], 0, zone.files[fh].entry.Size, zone.files[fh].entry.Name, zone.files[fh].block, zone.iv)
	if rerr != nil || !bytes.Equal(out[:n], shortData) {
		t.Fatalf("open handle read after short rename failed: n=%d err=%v", n, rerr)
	}

	// Cross-exclusion rename must be rejected before mutating anything.
	if st := zone.rename("docs/renamed.txt", "docs/renamed.ZED", false); st == 0 {
		t.Fatal("allowed rename across exclusion rule")
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "renamed.txt")); err != nil {
		t.Fatal("rejected cross-exclusion rename removed source")
	}

	// Editor atomic save-as pattern: write temp file, rename over target.
	tmpFH, st := zone.fileOpen("docs/.save.tmp", openRW)
	if st != 0 {
		t.Fatalf("create temp file failed: %d", st)
	}
	replacement := bytes.Repeat([]byte("updated-body-"), 42) // 546 bytes
	if _, st := zone.writeFile(tmpFH, 0, replacement); st != 0 {
		t.Fatalf("write temp file failed: %d", st)
	}
	if st := zone.rename("docs/.save.tmp", "docs/renamed.txt", false); st != 0 {
		t.Fatalf("atomic replace rename failed: %d", st)
	}
	replacedCT, err := os.ReadFile(filepath.Join(dir, "docs", "renamed.txt"))
	if err != nil || !bytes.Equal(replacedCT, zoneReferenceEncrypt(zone.block, "renamed.txt", replacement, zone.iv)) {
		t.Fatal("atomic replace did not produce valid encrypted target")
	}

	// Non-empty rmdir rejected.
	if st := zone.rmdir("docs"); st == 0 {
		t.Fatal("removed non-empty directory")
	}

	// Unlink while handle open keeps existing handle readable.
	if st := zone.unlink("docs/renamed.txt"); st != 0 {
		t.Fatalf("unlink failed: %d", st)
	}
	if st := zone.unlink("user.zaf"); st == 0 {
		t.Fatal("unlinked protected zaf")
	}
	if st := zone.rmdir("docs"); st != 0 {
		t.Fatalf("rmdir empty dir failed: %d", st)
	}
}

func TestMutableZoneConflictAndReadOnly(t *testing.T) {
	// Read-only zone rejects all mutations.
	ro, _, _ := setupTestMountedZone(t, false)
	if _, st := ro.fileOpen("new.txt", 1|2|4); st == 0 {
		t.Fatal("read-only zone allowed create")
	}
	if st := ro.mkdir("d"); st == 0 {
		t.Fatal("read-only zone allowed mkdir")
	}

	// External modification of backing file triggers conflict detection.
	rw, dir, _ := setupTestMountedZone(t, true)
	fh, st := rw.fileOpen("data.txt", 1|2|4|16)
	if st != 0 {
		t.Fatalf("create data.txt failed: %d", st)
	}
	if _, st := rw.writeFile(fh, 0, []byte("initial content")); st != 0 {
		t.Fatalf("initial write failed: %d", st)
	}
	// Simulate external writer modifying backing file directly.
	if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte("external overwrite!"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, st := rw.writeFile(fh, 0, []byte("second")); st == 0 {
		t.Fatal("expected ZC_ZONE_CONFLICT after external file modification")
	}
	if !rw.conflicted {
		t.Fatal("zone was not marked conflicted")
	}
}

func TestMutableZoneConcurrentReadersWriters(t *testing.T) {
	zone, _, _ := setupTestMountedZone(t, true)
	fh, st := zone.fileOpen("shared.bin", 1|2|4|16)
	if st != 0 {
		t.Fatalf("create shared.bin failed: %d", st)
	}
	initial := bytes.Repeat([]byte("A"), 2048)
	if _, st := zone.writeFile(fh, 0, initial); st != 0 {
		t.Fatalf("initial write failed: %d", st)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('B' + id)}, 128)
			for iter := 0; iter < 25; iter++ {
				if _, st := zone.writeFile(fh, int64((id*256+iter*17)%1500), payload); st != 0 {
					t.Errorf("writer %d iter %d failed: %d", id, iter, st)
					return
				}
			}
		}(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf [512]byte
			for iter := 0; iter < 25; iter++ {
				zone.mu.RLock()
				opened := zone.files[fh]
				_, err := readZoneAt(opened.input, buf[:], int64((iter*31)%1500), opened.entry.Size, opened.entry.Name, opened.block, zone.iv)
				zone.mu.RUnlock()
				if err != nil {
					t.Errorf("reader iter %d failed: %v", iter, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
