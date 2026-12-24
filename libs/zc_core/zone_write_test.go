package main

import (
	"bytes"
	"crypto/aes"
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type memBackingFile struct {
	data         []byte
	failWriteAt  error
	failSync     error
	shortWrite   bool
	failAfterOps int
	ops          int
}

func (m *memBackingFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memBackingFile) WriteAt(p []byte, off int64) (int, error) {
	m.ops++
	if m.failWriteAt != nil {
		return 0, m.failWriteAt
	}
	if m.failAfterOps > 0 && m.ops >= m.failAfterOps {
		return 0, syscall.ENOSPC
	}
	if m.shortWrite && len(p) > 1 {
		p = p[:1]
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	end := int(off) + len(p)
	if end > len(m.data) {
		grown := make([]byte, end)
		copy(grown, m.data)
		m.data = grown
	}
	return copy(m.data[off:], p), nil
}

func (m *memBackingFile) Truncate(size int64) error {
	if size < 0 {
		return errors.New("negative size")
	}
	if size < int64(len(m.data)) {
		m.data = m.data[:size]
	} else if size > int64(len(m.data)) {
		grown := make([]byte, size)
		copy(grown, m.data)
		m.data = grown
	}
	return nil
}

func (m *memBackingFile) Sync() error { return m.failSync }
func (m *memBackingFile) Stat() (fs.FileInfo, error) {
	return memFileInfo(len(m.data)), nil
}

type memFileInfo int64

func (fi memFileInfo) Name() string       { return "mem" }
func (fi memFileInfo) Size() int64        { return int64(fi) }
func (fi memFileInfo) Mode() fs.FileMode  { return 0600 }
func (fi memFileInfo) ModTime() time.Time { return time.Time{} }
func (fi memFileInfo) IsDir() bool        { return false }
func (fi memFileInfo) Sys() any           { return nil }

func TestZoneWriteBoundariesAgainstOracle(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x4a}, 32))
	iv := [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	const name = "Document.TXT"
	sizes := []int{0, 1, 15, 16, 17, 31, 32, 33, 511, 512, 513, 526, 527, 528, 529, 1024, 1025, 1039, 1040, 4097}

	// Verify create/write from empty for every boundary size against zoneReferenceEncrypt.
	for _, size := range sizes {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*29 + i/128 + 3)
		}
		var mem memBackingFile
		newSize, n, err := writeZoneAt(&mem, 0, plain, 0, name, block, iv)
		if err != nil || n != size || newSize != int64(size) {
			t.Fatalf("size %d write failed: newSize=%d n=%d err=%v", size, newSize, n, err)
		}
		want := zoneReferenceEncrypt(block, name, plain, iv)
		if !bytes.Equal(mem.data, want) {
			t.Fatalf("size %d ciphertext differs from zoneReferenceEncrypt oracle", size)
		}
	}

	// Verify every pairwise truncate transition (grow & shrink across short/block/merged-tail).
	for _, from := range sizes {
		src := make([]byte, from)
		for i := range src {
			src[i] = byte(i*17 + 5)
		}
		for _, to := range sizes {
			mem := memBackingFile{data: bytes.Clone(zoneReferenceEncrypt(block, name, src, iv))}
			if err := truncateZoneFile(&mem, int64(from), int64(to), name, block, iv); err != nil {
				t.Fatalf("truncate %d->%d failed: %v", from, to, err)
			}
			wantPlain := make([]byte, to)
			copy(wantPlain, src)
			want := zoneReferenceEncrypt(block, name, wantPlain, iv)
			if !bytes.Equal(mem.data, want) {
				t.Fatalf("truncate %d->%d ciphertext differs from oracle (got %d bytes, want %d)", from, to, len(mem.data), len(want))
			}
		}
	}
}

func TestZoneWriteZeroGapsAndShortRename(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x91}, 32))
	iv := [16]byte{0xab, 0xcd, 0xef, 0x01}
	var mem memBackingFile
	var plain []byte
	apply := func(off int, data []byte) {
		t.Helper()
		newSize, _, err := writeZoneAt(&mem, int64(off), data, int64(len(plain)), "short.txt", block, iv)
		if err != nil {
			t.Fatalf("write off=%d len=%d failed: %v", off, len(data), err)
		}
		if off+len(data) > len(plain) {
			grown := make([]byte, off+len(data))
			copy(grown, plain)
			plain = grown
		}
		copy(plain[off:], data)
		if newSize != int64(len(plain)) {
			t.Fatalf("size mismatch: got %d want %d", newSize, len(plain))
		}
		want := zoneReferenceEncrypt(block, "short.txt", plain, iv)
		if !bytes.Equal(mem.data, want) {
			t.Fatalf("oracle mismatch after off=%d len=%d (size=%d)", off, len(data), len(plain))
		}
	}

	apply(5, []byte("abc"))       // 0 -> 8 with leading zero gap
	apply(14, []byte("Z"))        // 8 -> 15 with gap
	apply(15, []byte("XY"))       // 15 -> 17 crossing short->block boundary
	apply(520, []byte("TAIL"))    // 17 -> 524 crossing merged tail
	apply(528, []byte("NEWTAIL")) // 524 -> 535 splitting merged tail
	apply(0, []byte("OVER"))      // partial overwrite in chunk 0

	// Short file rename re-encryption verified against independent reader & oracle.
	shortPlain := []byte("tiny payload!")
	oldCT := zoneReferenceEncrypt(block, "oldname.txt", shortPlain, iv)
	newCT, err := reencryptZoneShortFile(oldCT, "oldname.txt", "newname.txt", block, iv)
	if err != nil {
		t.Fatalf("reencryptZoneShortFile failed: %v", err)
	}
	if !bytes.Equal(newCT, zoneReferenceEncrypt(block, "newname.txt", shortPlain, iv)) {
		t.Fatal("renamed short file ciphertext differs from oracle")
	}
	var out bytes.Buffer
	if err := decryptZoneFile(&out, bytes.NewReader(newCT), "NEWNAME.TXT", int64(len(shortPlain)), block, iv); err != nil ||
		!bytes.Equal(out.Bytes(), shortPlain) {
		t.Fatalf("renamed short file did not decrypt cleanly: %v", err)
	}
}

func TestZoneWriteRandomizedEdits(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x33}, 32))
	iv := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50}
	rng := rand.New(rand.NewSource(4242))
	var mem memBackingFile
	var plain []byte
	const name = "fuzz.bin"

	for step := 0; step < 300; step++ {
		if rng.Intn(4) == 0 {
			// Truncate up or down.
			newLen := rng.Intn(1600)
			if err := truncateZoneFile(&mem, int64(len(plain)), int64(newLen), name, block, iv); err != nil {
				t.Fatalf("step %d truncate %d->%d: %v", step, len(plain), newLen, err)
			}
			next := make([]byte, newLen)
			copy(next, plain)
			plain = next
		} else {
			off := rng.Intn(len(plain) + 600)
			if off > 2000 {
				off = rng.Intn(1200)
			}
			data := make([]byte, rng.Intn(700)+1)
			rng.Read(data)
			newSize, _, err := writeZoneAt(&mem, int64(off), data, int64(len(plain)), name, block, iv)
			if err != nil {
				t.Fatalf("step %d write off=%d len=%d: %v", step, off, len(data), err)
			}
			if off+len(data) > len(plain) {
				next := make([]byte, off+len(data))
				copy(next, plain)
				plain = next
			}
			copy(plain[off:], data)
			if newSize != int64(len(plain)) {
				t.Fatalf("step %d size mismatch %d != %d", step, newSize, len(plain))
			}
		}
		want := zoneReferenceEncrypt(block, name, plain, iv)
		if !bytes.Equal(mem.data, want) {
			t.Fatalf("step %d ciphertext mismatch (size=%d)", step, len(plain))
		}
	}
}

func TestZoneWriteFaultInjection(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x77}, 32))
	iv := [16]byte{0xfe}
	mem := memBackingFile{failWriteAt: syscall.ENOSPC}
	if _, _, err := writeZoneAt(&mem, 0, bytes.Repeat([]byte("a"), 100), 0, "f.txt", block, iv); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("expected ENOSPC, got %v", err)
	}
	mem2 := memBackingFile{shortWrite: true}
	data := bytes.Repeat([]byte("x"), 1100)
	if _, _, err := writeZoneAt(&mem2, 0, data, 0, "f.txt", block, iv); err != nil {
		t.Fatalf("short writes should loop until complete, got %v", err)
	}
	if !bytes.Equal(mem2.data, zoneReferenceEncrypt(block, "f.txt", data, iv)) {
		t.Fatal("looped short writes produced incorrect ciphertext")
	}
	mem3 := memBackingFile{failAfterOps: 2}
	if _, _, err := writeZoneAt(&mem3, 0, bytes.Repeat([]byte("z"), 2048), 0, "f.txt", block, iv); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("expected interrupted ENOSPC, got %v", err)
	}

	// Verify real *os.File compatibility and zero staging files.
	dir := t.TempDir()
	path := filepath.Join(dir, "real.bin")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	payload := bytes.Repeat([]byte("real-os-file"), 60)
	if _, _, err := writeZoneAt(f, 0, payload, 0, "real.bin", block, iv); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staging files in dir: %v %v", entries, err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, zoneReferenceEncrypt(block, "real.bin", payload, iv)) {
		t.Fatal("real os.File write differs from oracle")
	}
}

func BenchmarkZoneWrites(b *testing.B) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x72}, 32))
	iv := [16]byte{0xfe, 0x12, 0xba}
	const fileSize = 8*1024*1024 + 7
	mem := memBackingFile{data: make([]byte, fileSize)}

	b.Run("Sequential64KiB", func(b *testing.B) {
		input := make([]byte, 64*1024)
		b.SetBytes(int64(len(input)))
		b.ReportAllocs()
		var offset int64
		for b.Loop() {
			if _, _, err := writeZoneAt(&mem, offset, input, fileSize, "file", block, iv); err != nil {
				b.Fatal(err)
			}
			offset += int64(len(input))
			if offset+int64(len(input)) > fileSize {
				offset = 0
			}
		}
	})
	b.Run("Random4KiB", func(b *testing.B) {
		input := make([]byte, 4*1024)
		b.SetBytes(int64(len(input)))
		b.ReportAllocs()
		var offset int64
		for b.Loop() {
			if _, _, err := writeZoneAt(&mem, offset, input, fileSize, "file", block, iv); err != nil {
				b.Fatal(err)
			}
			offset = (offset + 104729) % (fileSize - int64(len(input)) + 1)
		}
	})
}
