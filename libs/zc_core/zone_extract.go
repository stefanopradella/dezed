package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/go-fde/zed"
)

const (
	zoneChunkBytes    = 512
	maxZoneChunkBytes = zoneChunkBytes + aes.BlockSize - 1
)

func authenticateZone(control zoneControl, key *rsa.PrivateKey) (cipher.Block, C.int) {
	recipient, err := control.zafRecipient(&key.PublicKey)
	if err != nil {
		return nil, archiveError(err)
	}
	var zoneKey [zoneKeyBytes]byte
	defer clear(zoneKey[:])
	// Keep a random substitute on invalid RSA padding, and always require the
	// seal before using the result. Neither failure reveals the failing check.
	if _, err := rand.Read(zoneKey[:]); err != nil {
		return nil, C.ZC_ZONE_AUTHENTICATION_ERROR
	}
	if err := rsa.DecryptPKCS1v15SessionKey(rand.Reader, key, recipient.wrappedKey, zoneKey[:]); err != nil {
		return nil, C.ZC_ZONE_AUTHENTICATION_ERROR
	}
	block, _ := aes.NewCipher(zoneKey[:])
	if !verifyZoneSeal(block, control.seal) {
		return nil, C.ZC_ZONE_AUTHENTICATION_ERROR
	}
	return block, C.ZC_OK
}

func verifyZoneSeal(block cipher.Block, seal zoneSeal) bool {
	var wrapped [zoneKeyBytes + aes.BlockSize]byte
	defer clear(wrapped[:])
	cipher.NewCBCDecrypter(block, seal.iv).CryptBlocks(wrapped[:], seal.wrappedKey)
	padding := [aes.BlockSize]byte{16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16}
	paddingMatches := subtle.ConstantTimeCompare(wrapped[zoneKeyBytes:], padding[:])
	// ZoneCentral authenticates the decoded records before the seal directly.
	mac := hmac.New(sha256.New, wrapped[:zoneKeyBytes])
	mac.Write(seal.body)
	var tag [sha256.Size]byte
	return paddingMatches&subtle.ConstantTimeCompare(mac.Sum(tag[:0]), seal.tag) == 1
}

func exportZone(source *os.Root, control zoneControl, block cipher.Block, destination string, overwrite bool) C.int {
	entries, err := listZoneFiles(source, control)
	if err != nil {
		return archiveError(err)
	}
	output, status := openZoneDestination(source, destination)
	if status != C.ZC_OK {
		return status
	}
	defer output.Close()
	return publishEntries(output, entries, overwrite, func(i int) (string, C.int) {
		entry := entries[i]
		input, info, err := openZoneFile(source, entry.Path)
		if err != nil || !zoneFileUnchanged(info, entry) {
			if input != nil {
				input.Close()
			}
			return "", C.ZC_EXTRACTION_ERROR
		}
		defer input.Close()
		return stageFile(output, entry.Path, func(file *os.File) C.int {
			var err error
			if zoneExcluded(control.exceptions, entry.Path) {
				_, err = io.CopyN(file, input, entry.Size)
			} else {
				err = decryptZoneFile(file, input, entry.Name, entry.Size, block, control.iv)
			}
			info, statErr := input.Stat()
			if err != nil || statErr != nil || !zoneFileUnchanged(info, entry) {
				return C.ZC_EXTRACTION_ERROR
			}
			return C.ZC_OK
		})
	})
}

func zoneFileUnchanged(info fs.FileInfo, entry zed.Entry) bool {
	return info.Size() == entry.Size && info.ModTime().Equal(entry.Modified)
}

func openZoneRoot(path string) (*os.Root, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fs.ErrInvalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		if err == nil {
			err = fs.ErrInvalid
		}
		return nil, err
	}
	return root, nil
}

func openZoneFile(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	entry, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, nil, zed.ErrFormat
	}
	file, err := root.OpenFile(name, zoneReadFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(entry, opened) {
		file.Close()
		if err == nil {
			err = zed.ErrFormat
		}
		return nil, nil, err
	}
	return file, opened, nil
}

func listZoneFiles(root *os.Root, control zoneControl) ([]zed.Entry, error) {
	var entries []zed.Entry
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == "." {
			if name != "." && entry != nil && entry.IsDir() && errors.Is(err, fs.ErrPermission) {
				// WalkDir reports the read error immediately after visiting the directory.
				entries = entries[:len(entries)-1]
				return fs.SkipDir
			}
			return err
		}
		if !validOutputName(entry.Name()) || (!entry.IsDir() && !entry.Type().IsRegular()) {
			return zed.ErrFormat
		}
		if strings.EqualFold(entry.Name(), zoneControlName) {
			if path.Dir(name) != "." {
				return zed.ErrUnsupported
			}
			controlInfo, err := root.Lstat(zoneControlName)
			info, entryErr := entry.Info()
			if err != nil || entryErr != nil || !info.Mode().IsRegular() || !os.SameFile(info, controlInfo) {
				return zed.ErrFormat
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return zed.ErrFormat
		}
		if !info.IsDir() && path.Dir(name) == "." && info.Size() == control.encodedSize {
			upper := strings.ToUpper(entry.Name())
			backup, _ := path.Match("__*.ZC*", upper)
			if upper == "ZONE.SAV" || backup {
				identical, err := isControlBackup(root, name, control)
				if err != nil || identical {
					return err
				}
			}
		}
		entries = append(entries, zed.Entry{Name: entry.Name(), Path: name, Dir: info.IsDir(),
			Size: info.Size(), Modified: info.ModTime()})
		return nil
	})
	return entries, err
}

func isControlBackup(root *os.Root, name string, control zoneControl) (bool, error) {
	file, _, err := openZoneFile(root, name)
	if err != nil {
		return false, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, control.encodedSize+1))
	return size == control.encodedSize && bytes.Equal(hash.Sum(nil), control.encodedDigest[:]), err
}

func openZoneDestination(source *os.Root, destination string) (*os.Root, C.int) {
	name, err := filepath.Abs(destination)
	if err != nil {
		return nil, C.ZC_OUTPUT_ERROR
	}
	sourceInfo, err := source.Stat(".")
	if err != nil {
		return nil, C.ZC_INPUT_ERROR
	}
	var basePath string
	var baseInfo fs.FileInfo
	for parent := name; ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, C.ZC_OUTPUT_ERROR
		case !info.IsDir():
			return nil, C.ZC_OUTPUT_EXISTS
		case os.SameFile(info, sourceInfo):
			return nil, C.ZC_ZONE_OUTPUT_OVERLAP
		case baseInfo == nil:
			basePath, baseInfo = parent, info
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	relative, err := filepath.Rel(basePath, name)
	if err != nil || baseInfo == nil {
		return nil, C.ZC_OUTPUT_ERROR
	}
	if relative == "." {
		// An existing ancestor destination can resolve one of the output paths
		// back into the source, even though the destination root is outside it.
		canonicalSource, err := filepath.EvalSymlinks(source.Name())
		if err != nil {
			return nil, C.ZC_INPUT_ERROR
		}
		canonicalSource, err = filepath.Abs(canonicalSource)
		if err != nil {
			return nil, C.ZC_INPUT_ERROR
		}
		for parent := filepath.Dir(canonicalSource); ; parent = filepath.Dir(parent) {
			info, err := os.Stat(parent)
			if err != nil {
				return nil, C.ZC_INPUT_ERROR
			}
			if os.SameFile(info, baseInfo) {
				return nil, C.ZC_ZONE_OUTPUT_OVERLAP
			}
			if filepath.Dir(parent) == parent {
				break
			}
		}
	}
	base, err := os.OpenRoot(basePath)
	if err != nil {
		return nil, C.ZC_OUTPUT_ERROR
	}
	defer base.Close()
	if info, err := base.Stat("."); err != nil || !os.SameFile(baseInfo, info) {
		return nil, C.ZC_OUTPUT_ERROR
	}
	if err := base.MkdirAll(relative, 0700); err != nil {
		return nil, C.ZC_OUTPUT_ERROR
	}
	output, err := base.OpenRoot(relative)
	if err != nil {
		return nil, C.ZC_OUTPUT_ERROR
	}
	return output, C.ZC_OK
}

func zoneExcluded(rules []zoneException, name string) bool {
	name = strings.ToUpper(name)
	base := path.Base(name)
	for _, rule := range rules {
		if !rule.recursive && base != name {
			continue
		}
		if !strings.Contains(rule.pattern, "/") {
			if zoneWildcard(rule.pattern, base) {
				return true
			}
			continue
		}
		if zonePathPattern(rule.pattern, name) {
			return true
		}
	}
	return false
}

func zonePathPattern(pattern, name string) bool {
	for {
		part, rest, hasSlash := strings.Cut(pattern, "/")
		segment, remaining, next := strings.Cut(name, "/")
		if hasSlash != next || !zoneWildcard(part, segment) {
			return false
		}
		if !next {
			return true
		}
		pattern, name = rest, remaining
	}
}

// Within a Windows path component, only '*' and '?' are wildcards.
func zoneWildcard(pattern, name string) bool {
	tokens, chars := []rune(pattern), []rune(name)
	patternIndex, nameIndex, star, retry := 0, 0, -1, 0
	for nameIndex < len(chars) {
		switch {
		case patternIndex < len(tokens) && tokens[patternIndex] == '*':
			star, retry = patternIndex, nameIndex
			patternIndex++
		case patternIndex < len(tokens) && (tokens[patternIndex] == '?' || tokens[patternIndex] == chars[nameIndex]):
			nameIndex++
			patternIndex++
		case star >= 0:
			retry++
			nameIndex, patternIndex = retry, star+1
		default:
			return false
		}
	}
	for patternIndex < len(tokens) && tokens[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(tokens)
}

func decryptZoneFile(output io.Writer, input io.Reader, name string, size int64, block cipher.Block, zoneIV [aes.BlockSize]byte) error {
	if size < 0 {
		return zed.ErrFormat
	}
	if size == 0 {
		return nil
	}
	if size < aes.BlockSize {
		return decryptZoneShortFile(output, input, name, size, block, zoneIV)
	}
	var buffer [maxZoneChunkBytes]byte
	var iv [aes.BlockSize]byte
	defer clear(buffer[:])
	defer clear(iv[:])
	for index := uint64(0); size > 0; index++ {
		// Merge a trailing sub-block tail (1..15 bytes) into the preceding
		// 512-byte chunk so every CBC-CS3 chunk has at least one full block.
		chunkSize := int64(zoneChunkBytes)
		if size < zoneChunkBytes+aes.BlockSize {
			chunkSize = size
		}
		chunk := buffer[:chunkSize]
		if _, err := io.ReadFull(input, chunk); err != nil {
			return err
		}
		iv = zoneIV
		binary.LittleEndian.PutUint64(iv[:], binary.LittleEndian.Uint64(iv[:])^index)
		block.Encrypt(iv[:], iv[:])
		decryptZoneChunk(block, iv[:], chunk)
		if n, err := output.Write(chunk); err != nil {
			return err
		} else if n != len(chunk) {
			return io.ErrShortWrite
		}
		size -= chunkSize
	}
	return nil
}

func decryptZoneShortFile(output io.Writer, input io.Reader, name string, size int64, block cipher.Block, zoneIV [aes.BlockSize]byte) error {
	if name == "" {
		return zed.ErrFormat
	}
	var buffer [aes.BlockSize]byte
	var mask [aes.BlockSize]byte
	defer clear(buffer[:])
	defer clear(mask[:])
	chunk := buffer[:size]
	if _, err := io.ReadFull(input, chunk); err != nil {
		return err
	}
	zoneShortFileMask(block, zoneIV, name, &mask)
	subtle.XORBytes(chunk, chunk, mask[:size])
	if n, err := output.Write(chunk); err != nil {
		return err
	} else if n != len(chunk) {
		return io.ErrShortWrite
	}
	return nil
}

func zoneShortFileMask(block cipher.Block, zoneIV [aes.BlockSize]byte, name string, mask *[aes.BlockSize]byte) {
	units := utf16.Encode([]rune(strings.ToUpper(name)))
	encoded := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(encoded[i*2:], unit)
	}
	digest := sha256.Sum256(encoded)
	defer clear(digest[:])
	subtle.XORBytes(mask[:], zoneIV[:], digest[:aes.BlockSize])
	block.Encrypt(mask[:], mask[:])
}

// decryptZoneChunk takes a chunk containing at least one complete AES block.
func decryptZoneChunk(block cipher.Block, iv, chunk []byte) {
	if len(chunk) == aes.BlockSize {
		block.Decrypt(chunk, chunk)
		subtle.XORBytes(chunk, chunk, iv)
		return
	}
	// CBC-CS3 transmits the final CBC block before the retained bytes of
	// the penultimate block, even when both blocks are full (SP 800-38A).
	tailSize := (len(chunk)-1)%aes.BlockSize + 1
	headSize := len(chunk) - aes.BlockSize - tailSize
	last := chunk[headSize : headSize+aes.BlockSize]
	stolen := chunk[headSize+aes.BlockSize:]
	var decoded, penultimate [aes.BlockSize]byte
	defer clear(decoded[:])
	defer clear(penultimate[:])
	block.Decrypt(decoded[:], last)
	copy(penultimate[:], stolen)
	copy(penultimate[tailSize:], decoded[tailSize:])
	subtle.XORBytes(stolen, stolen, decoded[:tailSize])
	block.Decrypt(last, penultimate[:])
	previous := iv
	if headSize != 0 {
		previous = chunk[headSize-aes.BlockSize : headSize]
	}
	subtle.XORBytes(last, last, previous)
	if headSize != 0 {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(chunk[:headSize], chunk[:headSize])
	}
}
