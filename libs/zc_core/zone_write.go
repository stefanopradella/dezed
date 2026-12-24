package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"io/fs"

	"github.com/go-fde/zed"
)

type zoneBackingFile interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Truncate(size int64) error
	Sync() error
	Stat() (fs.FileInfo, error)
}

func writeZoneBytes(file zoneBackingFile, data []byte, offset int64) error {
	for len(data) > 0 {
		n, err := file.WriteAt(data, offset)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
		offset += int64(n)
	}
	return nil
}

// encryptZoneChunk is the exact inverse of decryptZoneChunk (SP 800-38A CBC-CS3).
// len(chunk) must be at least aes.BlockSize.
func encryptZoneChunk(block cipher.Block, iv, chunk []byte) {
	if len(chunk) == aes.BlockSize {
		subtle.XORBytes(chunk, chunk, iv)
		block.Encrypt(chunk, chunk)
		return
	}
	tailSize := (len(chunk)-1)%aes.BlockSize + 1
	headSize := len(chunk) - aes.BlockSize - tailSize
	if headSize != 0 {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(chunk[:headSize], chunk[:headSize])
		iv = chunk[headSize-aes.BlockSize : headSize]
	}
	var penultimate, last [aes.BlockSize]byte
	defer clear(penultimate[:])
	defer clear(last[:])
	// C_{n-1} = E_K(P_{n-1} XOR prev)
	subtle.XORBytes(penultimate[:], chunk[headSize:headSize+aes.BlockSize], iv)
	block.Encrypt(penultimate[:], penultimate[:])
	// C_n = E_K((P_n || 0*) XOR C_{n-1})
	copy(last[:], chunk[headSize+aes.BlockSize:])
	subtle.XORBytes(last[:], last[:], penultimate[:])
	block.Encrypt(last[:], last[:])
	// Output order for CBC-CS3: C_n || C_{n-1}[:tailSize]
	copy(chunk[headSize:headSize+aes.BlockSize], last[:])
	copy(chunk[headSize+aes.BlockSize:], penultimate[:tailSize])
}

func encryptZoneFileChunk(block cipher.Block, iv *[aes.BlockSize]byte, zoneIV [aes.BlockSize]byte, index uint64, chunk []byte) {
	*iv = zoneIV
	binary.LittleEndian.PutUint64(iv[:], binary.LittleEndian.Uint64(iv[:])^index)
	block.Encrypt(iv[:], iv[:])
	encryptZoneChunk(block, iv[:], chunk)
}

func reencryptZoneShortFile(ciphertext []byte, oldName, newName string, block cipher.Block, iv [aes.BlockSize]byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext) >= aes.BlockSize {
		return nil, zed.ErrFormat
	}
	if oldName == "" || newName == "" {
		return nil, zed.ErrFormat
	}
	out := make([]byte, len(ciphertext))
	copy(out, ciphertext)
	decryptZoneShortChunk(block, iv, oldName, out)
	decryptZoneShortChunk(block, iv, newName, out) // XOR mask is symmetric.
	return out, nil
}

// writeZoneAt applies a bounded plaintext write at offset to the backing file
// without creating any plaintext staging files. On success it returns the new
// logical file size and len(data).
func writeZoneAt(file zoneBackingFile, offset int64, data []byte, oldSize int64, name string, block cipher.Block, iv [aes.BlockSize]byte) (int64, int, error) {
	if offset < 0 || oldSize < 0 {
		return oldSize, 0, zed.ErrFormat
	}
	if len(data) == 0 {
		return oldSize, 0, nil
	}
	end := offset + int64(len(data))
	if end < offset {
		return oldSize, 0, zed.ErrFormat
	}
	newSize := max(oldSize, end)

	if block == nil {
		if err := writeZoneBytes(file, data, offset); err != nil {
			return oldSize, 0, err
		}
		return newSize, len(data), nil
	}

	// Short file path: old and new are both strictly < 16 bytes.
	if newSize < aes.BlockSize {
		if name == "" {
			return oldSize, 0, zed.ErrFormat
		}
		var plain [aes.BlockSize]byte
		defer clear(plain[:])
		if oldSize > 0 {
			if _, err := readZoneAt(file, plain[:oldSize], 0, oldSize, name, block, iv); err != nil {
				return oldSize, 0, err
			}
		}
		copy(plain[offset:end], data)
		decryptZoneShortChunk(block, iv, name, plain[:newSize])
		if err := writeZoneBytes(file, plain[:newSize], 0); err != nil {
			return oldSize, 0, err
		}
		return newSize, len(data), nil
	}

	// Determine dirty chunk range under newSize.
	dirtyStart := zoneChunkStart(newSize, offset)
	if oldSize > 0 && newSize != oldSize {
		oldLast := zoneChunkStart(oldSize, oldSize-1)
		newOldLast := zoneChunkStart(newSize, oldSize-1)
		dirtyStart = min(dirtyStart, min(oldLast, newOldLast))
	}
	if oldSize == 0 {
		dirtyStart = 0
	}
	dirtyEndStart := zoneChunkStart(newSize, end-1)
	dirtyEnd := dirtyEndStart + zoneChunkSize(newSize-dirtyEndStart)
	if oldSize > 0 && newSize > oldSize {
		newTailStart := zoneChunkStart(newSize, newSize-1)
		newTailEnd := newTailStart + zoneChunkSize(newSize-newTailStart)
		if dirtyEnd < newTailEnd {
			dirtyEnd = newTailEnd
		}
	}

	// Snapshot any old plaintext regions inside [dirtyStart, dirtyEnd) that are NOT
	// completely overwritten by data BEFORE writing anything, because changing a
	// merged final chunk changes chunk boundaries (e.g. 520 -> 528).
	var headSnap, tailSnap []byte
	var headSnapOff, tailSnapOff int64
	defer func() {
		clear(headSnap)
		clear(tailSnap)
	}()

	// Head region before offset.
	if dirtyStart < offset && dirtyStart < oldSize {
		headSnapOff = dirtyStart
		snapEnd := min(offset, oldSize)
		headSnap = make([]byte, snapEnd-headSnapOff)
		if _, err := readZoneAt(file, headSnap, headSnapOff, oldSize, name, block, iv); err != nil {
			return oldSize, 0, err
		}
	}
	// Tail region after end (when modifying inside an existing file).
	if end < oldSize && end < dirtyEnd {
		tailSnapOff = end
		snapEnd := min(dirtyEnd, oldSize)
		tailSnap = make([]byte, snapEnd-tailSnapOff)
		if _, err := readZoneAt(file, tailSnap, tailSnapOff, oldSize, name, block, iv); err != nil {
			return oldSize, 0, err
		}
	}

	// If transitioning from a short file (<16) and there's a gap before offset,
	// headSnap already captured [0:oldSize]. Also handle the case where
	// dirtyStart >= offset and end < oldSize wasn't the only partial piece
	// when oldSize changed a merged chunk.
	var scratch [maxZoneChunkBytes]byte
	var chunkIV [aes.BlockSize]byte
	defer clear(scratch[:])
	defer clear(chunkIV[:])

	for pos := dirtyStart; pos < dirtyEnd; {
		chunkLen := zoneChunkSize(newSize - pos)
		chunkEnd := pos + chunkLen
		chunk := scratch[:chunkLen]

		if pos >= offset && chunkEnd <= end {
			// Full chunk comes directly from caller's data: no read needed.
			copy(chunk, data[pos-offset:chunkEnd-offset])
		} else {
			clear(chunk)
			// Overlay head snapshot if overlapping.
			if len(headSnap) > 0 {
				ovStart := max(pos, headSnapOff)
				ovEnd := min(chunkEnd, headSnapOff+int64(len(headSnap)))
				if ovStart < ovEnd {
					copy(chunk[ovStart-pos:ovEnd-pos], headSnap[ovStart-headSnapOff:ovEnd-headSnapOff])
				}
			}
			// Overlay tail snapshot if overlapping.
			if len(tailSnap) > 0 {
				ovStart := max(pos, tailSnapOff)
				ovEnd := min(chunkEnd, tailSnapOff+int64(len(tailSnap)))
				if ovStart < ovEnd {
					copy(chunk[ovStart-pos:ovEnd-pos], tailSnap[ovStart-tailSnapOff:ovEnd-tailSnapOff])
				}
			}
			// Overlay new data if overlapping.
			ovStart := max(pos, offset)
			ovEnd := min(chunkEnd, end)
			if ovStart < ovEnd {
				copy(chunk[ovStart-pos:ovEnd-pos], data[ovStart-offset:ovEnd-offset])
			}
		}

		encryptZoneFileChunk(block, &chunkIV, iv, uint64(pos/zoneChunkBytes), chunk)
		if err := writeZoneBytes(file, chunk, pos); err != nil {
			return oldSize, 0, err
		}
		pos = chunkEnd
	}
	return newSize, len(data), nil
}

// truncateZoneFile resizes an encrypted or excluded zone file in place.
func truncateZoneFile(file zoneBackingFile, oldSize, newSize int64, name string, block cipher.Block, iv [aes.BlockSize]byte) error {
	if oldSize < 0 || newSize < 0 {
		return zed.ErrFormat
	}
	if oldSize == newSize {
		return nil
	}
	if block == nil || newSize == 0 {
		return file.Truncate(newSize)
	}

	// Transition to short file (1..15 bytes) from any size.
	if newSize < aes.BlockSize {
		if name == "" {
			return zed.ErrFormat
		}
		var plain [aes.BlockSize]byte
		defer clear(plain[:])
		if oldSize > 0 {
			copyLen := min(oldSize, newSize)
			if _, err := readZoneAt(file, plain[:copyLen], 0, oldSize, name, block, iv); err != nil {
				return err
			}
		}
		decryptZoneShortChunk(block, iv, name, plain[:newSize])
		if err := writeZoneBytes(file, plain[:newSize], 0); err != nil {
			return err
		}
		return file.Truncate(newSize)
	}

	// Growing an existing file: zero-fill the appended range via writeZoneAt?
	// Re-encrypt only the affected boundary chunks so large extends avoid huge allocations.
	if newSize > oldSize {
		var scratch [maxZoneChunkBytes]byte
		var chunkIV [aes.BlockSize]byte
		defer clear(scratch[:])
		defer clear(chunkIV[:])

		var start int64
		var snap []byte
		defer func() { clear(snap) }()
		if oldSize > 0 {
			oldLast := zoneChunkStart(oldSize, oldSize-1)
			newOldLast := zoneChunkStart(newSize, oldSize-1)
			start = min(oldLast, newOldLast)
			snap = make([]byte, oldSize-start)
			if _, err := readZoneAt(file, snap, start, oldSize, name, block, iv); err != nil {
				return err
			}
		}
		for pos := start; pos < newSize; {
			chunkLen := zoneChunkSize(newSize - pos)
			chunkEnd := pos + chunkLen
			chunk := scratch[:chunkLen]
			clear(chunk)
			if len(snap) > 0 && pos < oldSize {
				ovEnd := min(chunkEnd, oldSize)
				copy(chunk[:ovEnd-pos], snap[pos-start:ovEnd-start])
			}
			encryptZoneFileChunk(block, &chunkIV, iv, uint64(pos/zoneChunkBytes), chunk)
			if err := writeZoneBytes(file, chunk, pos); err != nil {
				return err
			}
			pos = chunkEnd
		}
		return nil
	}

	// Shrinking from oldSize > newSize >= aes.BlockSize:
	// Only the new final chunk (which may have been split or merged differently under oldSize) needs re-encryption.
	tailStart := zoneChunkStart(newSize, newSize-1)
	tailLen := zoneChunkSize(newSize - tailStart)
	var scratch [maxZoneChunkBytes]byte
	var chunkIV [aes.BlockSize]byte
	defer clear(scratch[:])
	defer clear(chunkIV[:])
	chunk := scratch[:tailLen]
	if _, err := readZoneAt(file, chunk, tailStart, oldSize, name, block, iv); err != nil {
		return err
	}
	encryptZoneFileChunk(block, &chunkIV, iv, uint64(tailStart/zoneChunkBytes), chunk)
	if err := writeZoneBytes(file, chunk, tailStart); err != nil {
		return err
	}
	return file.Truncate(newSize)
}
