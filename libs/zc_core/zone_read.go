package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/go-fde/zed"
)

func zoneChunkSize(remaining int64) int64 {
	// Fold a sub-block tail into its preceding chunk.
	if remaining < zoneChunkBytes+aes.BlockSize {
		return remaining
	}
	return zoneChunkBytes
}

func zoneChunkStart(size, offset int64) int64 {
	start := offset - offset%zoneChunkBytes
	if start > 0 && size-start < aes.BlockSize {
		return start - zoneChunkBytes
	}
	return start
}

func decryptZoneFileChunk(block cipher.Block, iv *[aes.BlockSize]byte, zoneIV [aes.BlockSize]byte, index uint64, chunk []byte) {
	*iv = zoneIV
	binary.LittleEndian.PutUint64(iv[:], binary.LittleEndian.Uint64(iv[:])^index)
	block.Encrypt(iv[:], iv[:])
	decryptZoneChunk(block, iv[:], chunk)
}

func decryptZoneShortChunk(block cipher.Block, iv [aes.BlockSize]byte, name string, chunk []byte) {
	units := utf16.Encode([]rune(strings.ToUpper(name)))
	encoded := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(encoded[i*2:], unit)
	}
	digest := sha256.Sum256(encoded)
	defer clear(digest[:])
	defer clear(iv[:])
	subtle.XORBytes(iv[:], iv[:], digest[:aes.BlockSize])
	block.Encrypt(iv[:], iv[:])
	subtle.XORBytes(chunk, chunk, iv[:len(chunk)])
}

func readZoneBytes(input io.ReaderAt, output []byte, offset int64) error {
	n, err := input.ReadAt(output, offset)
	if n == len(output) && err == io.EOF {
		return nil
	}
	if n != len(output) && (err == nil || err == io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readZoneAt fills a range clipped to the recorded file size. The caller must
// discard output on error. Complete chunks go directly into the output buffer.
func readZoneAt(input io.ReaderAt, output []byte, offset, size int64, name string, block cipher.Block, iv [aes.BlockSize]byte) (int, error) {
	if offset < 0 || size < 0 {
		return 0, zed.ErrFormat
	}
	if len(output) == 0 || offset >= size {
		return 0, nil
	}
	output = output[:min(int64(len(output)), size-offset)]
	count := len(output)
	if block == nil {
		if err := readZoneBytes(input, output, offset); err != nil {
			return 0, err
		}
		return count, nil
	}
	var scratch [maxZoneChunkBytes]byte
	defer clear(scratch[:])
	if size < aes.BlockSize {
		if name == "" {
			return 0, zed.ErrFormat
		}
		chunk := scratch[:size]
		if err := readZoneBytes(input, chunk, 0); err != nil {
			return 0, err
		}
		decryptZoneShortChunk(block, iv, name, chunk)
		return copy(output, chunk[offset:]), nil
	}

	end := offset + int64(count)
	var chunkIV [aes.BlockSize]byte
	defer clear(chunkIV[:])
	start := zoneChunkStart(size, offset)
	if offset != start {
		chunk := scratch[:zoneChunkSize(size-start)]
		if err := readZoneBytes(input, chunk, start); err != nil {
			return 0, err
		}
		decryptZoneFileChunk(block, &chunkIV, iv, uint64(start/zoneChunkBytes), chunk)
		n := copy(output, chunk[offset-start:])
		output = output[n:]
		offset += int64(n)
	}
	if len(output) == 0 {
		return count, nil
	}
	fullEnd := zoneChunkStart(size, end-1)
	if end-fullEnd == zoneChunkSize(size-fullEnd) {
		fullEnd = end
	}
	if offset < fullEnd {
		full := output[:fullEnd-offset]
		output = output[len(full):]
		if err := readZoneBytes(input, full, offset); err != nil {
			return 0, err
		}
		for len(full) != 0 {
			chunkSize := zoneChunkSize(size - offset)
			decryptZoneFileChunk(block, &chunkIV, iv, uint64(offset/zoneChunkBytes), full[:chunkSize])
			full = full[chunkSize:]
			offset += chunkSize
		}
	}
	if len(output) != 0 {
		chunk := scratch[:zoneChunkSize(size-offset)]
		if err := readZoneBytes(input, chunk, offset); err != nil {
			return 0, err
		}
		decryptZoneFileChunk(block, &chunkIV, iv, uint64(offset/zoneChunkBytes), chunk)
		copy(output, chunk)
	}
	return count, nil
}
