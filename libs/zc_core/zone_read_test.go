package main

import (
	"bytes"
	"crypto/aes"
	"errors"
	"io"
	"math"
	"math/rand"
	"sync"
	"testing"
)

func TestReadZoneAtRanges(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x93}, 32))
	iv := [16]byte{0x21, 0xef, 0x44, 0xab, 0x12, 0x64, 0x81, 0x55, 0xfe}
	const name = "Sample.txt"
	rng := rand.New(rand.NewSource(2685))
	plain := make([]byte, 4097)
	_, _ = rng.Read(plain)
	for _, size := range []int{0, 1, 8, 15, 16, 17, 31, 32, 511, 512, 513, 527, 528, 529, 1024, 1025, 1039, 1040, 4097} {
		ciphertext := zoneReferenceEncrypt(block, name, plain[:size], iv)
		reader := bytes.NewReader(ciphertext)
		var output [2048]byte
		check := func(offset, length int) {
			t.Helper()
			end := min(size, offset+length)
			want := plain[min(size, offset):end]
			output[len(want)] = 0xa4
			n, err := readZoneAt(reader, output[:length], int64(offset), int64(size), name, block, iv)
			if err != nil || n != len(want) || !bytes.Equal(output[:n], want) || output[len(want)] != 0xa4 {
				t.Fatalf("size %d, offset %d, length %d: got %d bytes (%v), want %d matching bytes", size, offset, length, n, err, len(want))
			}
		}
		for _, offset := range []int{0, 1, 15, 16, 510, 511, 512, 513, 526, 527, 528, 1023, 1024, max(0, size-1), size, size + 1} {
			for _, length := range []int{0, 1, 2, 16, 27, 128, 512, 513, 2047} {
				check(offset, length)
			}
		}
		for i := 0; i < 200; i++ {
			check(rng.Intn(size+2), rng.Intn(len(output)))
		}
	}
}

func TestReadZoneAtInvalidAndUnencrypted(t *testing.T) {
	data := []byte("unencrypted file")
	reader := bytes.NewReader(data)
	var output [64]byte
	if n, err := readZoneAt(reader, output[:], 7, int64(len(data)), "file", nil, [16]byte{}); err != nil ||
		n != len(data)-7 || !bytes.Equal(output[:n], data[7:]) {
		t.Fatalf("unencrypted range returned %d bytes, %v", n, err)
	}
	if n, err := readZoneAt(reader, output[:], math.MaxInt64, int64(len(data)), "file", nil, [16]byte{}); n != 0 || err != nil {
		t.Fatalf("reading beyond EOF returned %d bytes, %v", n, err)
	}
	if n, err := readZoneAt(reader, output[:], 0, int64(len(data)+1), "file", nil, [16]byte{}); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reading a truncated file returned %d bytes, %v", n, err)
	}
	if _, err := readZoneAt(reader, output[:], -1, int64(len(data)), "file", nil, [16]byte{}); err == nil {
		t.Fatal("accepted a negative offset")
	}
}

func TestReadZoneAtConcurrent(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x72}, 32))
	iv := [16]byte{0xfe, 0x12, 0xba}
	plain := make([]byte, 8199)
	_, _ = rand.New(rand.NewSource(2026)).Read(plain)
	reader := bytes.NewReader(zoneReferenceEncrypt(block, "file", plain, iv))
	var workers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		workers.Go(func() {
			var output [1023]byte
			for offset := worker * 111; offset+len(output) <= len(plain); offset += 113 {
				n, err := readZoneAt(reader, output[:], int64(offset), int64(len(plain)), "file", block, iv)
				if err != nil || n != len(output) || !bytes.Equal(output[:], plain[offset:offset+n]) {
					t.Errorf("worker %d, offset %d: got %d bytes, %v", worker, offset, n, err)
					return
				}
			}
		})
	}
	workers.Wait()
}

func BenchmarkZoneReads(b *testing.B) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x72}, 32))
	iv := [16]byte{0xfe, 0x12, 0xba}
	plain := make([]byte, 8*1024*1024+7)
	_, _ = rand.New(rand.NewSource(2026)).Read(plain)
	reader := bytes.NewReader(zoneReferenceEncrypt(block, "file", plain, iv))
	size := reader.Size()

	b.Run("Export", func(b *testing.B) {
		b.SetBytes(size)
		b.ReportAllocs()
		for b.Loop() {
			if _, err := reader.Seek(0, io.SeekStart); err != nil {
				b.Fatal(err)
			}
			if err := decryptZoneFile(io.Discard, reader, "file", size, block, iv); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Sequential64KiB", func(b *testing.B) {
		output := make([]byte, 64*1024)
		b.SetBytes(int64(len(output)))
		b.ReportAllocs()
		var offset int64
		for b.Loop() {
			n, err := readZoneAt(reader, output, offset, size, "file", block, iv)
			if err != nil || n != len(output) {
				b.Fatalf("offset %d: got %d bytes, %v", offset, n, err)
			}
			offset += int64(n)
			if offset+int64(len(output)) > size {
				offset = 0
			}
		}
	})
	b.Run("Random4KiB", func(b *testing.B) {
		output := make([]byte, 4*1024)
		b.SetBytes(int64(len(output)))
		b.ReportAllocs()
		var offset int64
		for b.Loop() {
			n, err := readZoneAt(reader, output, offset, size, "file", block, iv)
			if err != nil || n != len(output) {
				b.Fatalf("offset %d: got %d bytes, %v", offset, n, err)
			}
			offset = (offset + 104729) % (size - int64(len(output)) + 1)
		}
	})
}
