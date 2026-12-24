package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io/fs"
	"math"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/go-fde/zed"
)

type mountedZoneEntry struct {
	zed.Entry
	info      fs.FileInfo
	linkCount uint64
	excluded  bool
	unlinked  bool
	openCount int
}

type mountedZoneFile struct {
	input    *os.File
	entry    *mountedZoneEntry
	block    cipher.Block
	writable bool
}

type mountedZoneDir struct {
	children []string
	entries  map[string]mountedZoneEntry
}

type mountedZone struct {
	iv          [aes.BlockSize]byte
	excluded    []zoneException
	writable    bool
	controlInfo fs.FileInfo

	// Keep the source, namespace index, and open handles consistent across concurrent calls.
	mu         sync.RWMutex
	conflicted bool
	root       *os.Root
	block      cipher.Block
	entries    map[string]*mountedZoneEntry
	children   map[string][]string
	files      map[uint64]*mountedZoneFile
	dirs       map[uint64]mountedZoneDir
}

var mountedZones sync.Map // uint64 -> *mountedZone
var nextZoneHandle atomic.Uint64

func indexMountedZone(root *os.Root, control zoneControl, block cipher.Block, writable bool) (*mountedZone, error) {
	entries, err := listZoneFiles(root, control)
	if err != nil {
		return nil, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	var controlInfo fs.FileInfo
	if writable {
		controlInfo, err = root.Lstat(zoneControlName)
		if err != nil || !controlInfo.Mode().IsRegular() {
			if err == nil {
				err = zed.ErrFormat
			}
			return nil, err
		}
	}
	zone := &mountedZone{
		entries:     make(map[string]*mountedZoneEntry, len(entries)+1),
		children:    make(map[string][]string),
		iv:          control.iv,
		excluded:    control.exceptions,
		writable:    writable,
		controlInfo: controlInfo,
		root:        root,
		block:       block,
		files:       make(map[uint64]*mountedZoneFile),
		dirs:        make(map[uint64]mountedZoneDir),
	}
	zone.entries["."] = &mountedZoneEntry{
		Entry:     zed.Entry{Path: ".", Dir: true, Modified: rootInfo.ModTime()},
		linkCount: 2,
	}
	for _, entry := range entries {
		parent := path.Dir(entry.Path)
		indexed := &mountedZoneEntry{
			Entry:     entry,
			linkCount: 1,
			excluded:  zoneExcluded(control.exceptions, entry.Path),
		}
		if entry.Dir {
			indexed.linkCount = 2
			zone.entries[parent].linkCount++
		} else {
			info, err := root.Lstat(entry.Path)
			if err != nil {
				return nil, err
			}
			if !info.Mode().IsRegular() || !zoneFileUnchanged(info, entry) {
				return nil, zed.ErrFormat
			}
			indexed.info = info
		}
		zone.entries[entry.Path] = indexed
		zone.children[parent] = append(zone.children[parent], entry.Path)
	}
	return zone, nil
}

func lookupMountedZone(handle C.zc_zone_handle) *mountedZone {
	value, ok := mountedZones.Load(uint64(handle))
	if !ok {
		return nil
	}
	return value.(*mountedZone)
}

func setZoneEntry(output *C.zc_zone_entry, entry *mountedZoneEntry) {
	*output = C.zc_zone_entry{
		size:                 C.int64_t(entry.Size),
		modified_seconds:     C.int64_t(entry.Modified.Unix()),
		link_count:           C.uint64_t(entry.linkCount),
		modified_nanoseconds: C.int32_t(entry.Modified.Nanosecond()),
	}
	if entry.Dir {
		output.is_directory = 1
		output.size = 0
	}
}

func normalizeZoneRelPath(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if raw == "." {
		return ".", true
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return "", false
	}
	parts := strings.Split(raw, "/")
	for _, part := range parts {
		if !validOutputName(part) {
			return "", false
		}
	}
	return raw, true
}

func isProtectedZonePath(relPath string) bool {
	if relPath == "." {
		return false
	}
	base := path.Base(relPath)
	upper := strings.ToUpper(base)
	if upper == strings.ToUpper(zoneControlName) {
		return true // Root or nested .zcctl
	}
	if path.Dir(relPath) == "." {
		if upper == "ZONE.SAV" {
			return true
		}
		if backup, _ := path.Match("__*.ZC*", upper); backup {
			return true
		}
		if strings.HasSuffix(upper, ".ZAF") {
			return true
		}
	}
	return false
}

func zoneOSError(err error) C.int {
	if err == nil {
		return C.ZC_OK
	}
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return C.ZC_ZONE_NO_SPACE
	case errors.Is(err, syscall.EROFS):
		return C.ZC_ZONE_READ_ONLY
	case errors.Is(err, syscall.ENOTEMPTY):
		return C.ZC_ZONE_NOT_EMPTY
	case errors.Is(err, fs.ErrExist), errors.Is(err, syscall.EEXIST):
		return C.ZC_ZONE_EXISTS
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOENT):
		return C.ZC_ZONE_NOT_FOUND
	case errors.Is(err, syscall.EISDIR):
		return C.ZC_ZONE_IS_DIRECTORY
	case errors.Is(err, syscall.ENOTDIR):
		return C.ZC_ZONE_NOT_DIRECTORY
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return C.ZC_ZONE_ACCESS_DENIED
	case errors.Is(err, zed.ErrFormat):
		return C.ZC_INVALID_ARCHIVE
	default:
		return C.ZC_INPUT_ERROR
	}
}

func (z *mountedZone) checkControlLocked() C.int {
	if !z.writable {
		return C.ZC_OK
	}
	if z.conflicted {
		return C.ZC_ZONE_CONFLICT
	}
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	info, err := z.root.Lstat(zoneControlName)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, z.controlInfo) ||
		info.Size() != z.controlInfo.Size() || !info.ModTime().Equal(z.controlInfo.ModTime()) {
		z.conflicted = true
		return C.ZC_ZONE_CONFLICT
	}
	return C.ZC_OK
}

func (z *mountedZone) addChildLocked(parent, childPath string) {
	z.children[parent] = append(z.children[parent], childPath)
}

func (z *mountedZone) removeChildLocked(parent, childPath string) {
	list := z.children[parent]
	for i, existing := range list {
		if existing == childPath {
			copy(list[i:], list[i+1:])
			z.children[parent] = list[:len(list)-1]
			return
		}
	}
}

func (z *mountedZone) hasChildNameLocked(parent, name string) (string, bool) {
	for _, childPath := range z.children[parent] {
		if entry, ok := z.entries[childPath]; ok && entry.Name == name {
			return childPath, true
		}
	}
	return "", false
}

func (z *mountedZone) refreshNodeFromStatLocked(entry *mountedZoneEntry, info fs.FileInfo) {
	entry.info = info
	if !entry.Dir {
		entry.Size = info.Size()
	}
	entry.Modified = info.ModTime()
}

func (z *mountedZone) fileOpen(relPath string, flags int) (uint64, C.int) {
	relPath, ok := normalizeZoneRelPath(relPath)
	if !ok {
		return 0, C.ZC_INVALID_ARGUMENT
	}
	wantWrite := (flags & (int(C.ZC_ZONE_FILE_WRITE) | int(C.ZC_ZONE_FILE_CREATE) |
		int(C.ZC_ZONE_FILE_TRUNCATE) | int(C.ZC_ZONE_FILE_EXCL))) != 0
	if wantWrite && !z.writable {
		return 0, C.ZC_ZONE_READ_ONLY
	}

	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return 0, C.ZC_ZONE_BAD_HANDLE
	}
	if wantWrite {
		if st := z.checkControlLocked(); st != C.ZC_OK {
			return 0, st
		}
		if isProtectedZonePath(relPath) {
			return 0, C.ZC_ZONE_PROTECTED
		}
	}

	entry, exists := z.entries[relPath]
	if exists && entry.Dir {
		return 0, C.ZC_ZONE_IS_DIRECTORY
	}
	if exists && (flags&int(C.ZC_ZONE_FILE_CREATE)) != 0 && (flags&int(C.ZC_ZONE_FILE_EXCL)) != 0 {
		return 0, C.ZC_ZONE_EXISTS
	}

	if !exists {
		if (flags & int(C.ZC_ZONE_FILE_CREATE)) == 0 {
			return 0, C.ZC_ZONE_NOT_FOUND
		}
		parent := path.Dir(relPath)
		parentEntry, ok := z.entries[parent]
		if !ok {
			return 0, C.ZC_ZONE_NOT_FOUND
		}
		if !parentEntry.Dir {
			return 0, C.ZC_ZONE_NOT_DIRECTORY
		}
		file, err := z.root.OpenFile(relPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return 0, zoneOSError(err)
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			z.root.Remove(relPath)
			return 0, C.ZC_INPUT_ERROR
		}
		entry = &mountedZoneEntry{
			Entry: zed.Entry{
				Name:     path.Base(relPath),
				Path:     relPath,
				Dir:      false,
				Size:     info.Size(),
				Modified: info.ModTime(),
			},
			info:      info,
			linkCount: 1,
			excluded:  zoneExcluded(z.excluded, relPath),
			openCount: 1,
		}
		z.entries[relPath] = entry
		z.addChildLocked(parent, relPath)
		if pInfo, err := z.root.Stat(parent); err == nil {
			parentEntry.Modified = pInfo.ModTime()
		}
		var block cipher.Block
		if !entry.excluded {
			block = z.block
		}
		id := nextZoneHandle.Add(1)
		z.files[id] = &mountedZoneFile{input: file, entry: entry, block: block, writable: wantWrite}
		return id, C.ZC_OK
	}

	var file *os.File
	var info fs.FileInfo
	var err error
	if wantWrite {
		linfo, lerr := z.root.Lstat(relPath)
		if lerr != nil {
			return 0, zoneOSError(lerr)
		}
		if !linfo.Mode().IsRegular() {
			return 0, C.ZC_INVALID_ARCHIVE
		}
		file, err = z.root.OpenFile(relPath, os.O_RDWR, 0)
		if err == nil {
			info, err = file.Stat()
			if err == nil && (!info.Mode().IsRegular() || !os.SameFile(linfo, info)) {
				file.Close()
				return 0, C.ZC_ZONE_CONFLICT
			}
		}
	} else {
		file, info, err = openZoneFile(z.root, entry.Path)
	}
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, zed.ErrFormat):
			if z.writable {
				z.conflicted = true
				return 0, C.ZC_ZONE_CONFLICT
			}
			return 0, C.ZC_ZONE_STALE
		case errors.Is(err, fs.ErrPermission):
			return 0, C.ZC_ZONE_ACCESS_DENIED
		default:
			return 0, zoneOSError(err)
		}
	}
	if !os.SameFile(info, entry.info) || !zoneFileUnchanged(info, entry.Entry) {
		file.Close()
		if z.writable {
			z.conflicted = true
			return 0, C.ZC_ZONE_CONFLICT
		}
		return 0, C.ZC_ZONE_STALE
	}
	if wantWrite && (flags&int(C.ZC_ZONE_FILE_TRUNCATE)) != 0 {
		if err := file.Truncate(0); err != nil {
			file.Close()
			return 0, zoneOSError(err)
		}
		if stInfo, err := file.Stat(); err == nil {
			z.refreshNodeFromStatLocked(entry, stInfo)
		} else {
			entry.Size = 0
		}
	}
	var block cipher.Block
	if !entry.excluded {
		block = z.block
	}
	entry.openCount++
	id := nextZoneHandle.Add(1)
	z.files[id] = &mountedZoneFile{input: file, entry: entry, block: block, writable: wantWrite}
	return id, C.ZC_OK
}

func (z *mountedZone) writeFile(fileID uint64, offset int64, data []byte) (int, C.int) {
	if !z.writable {
		return 0, C.ZC_ZONE_READ_ONLY
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return 0, C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return 0, st
	}
	opened, ok := z.files[fileID]
	if !ok {
		return 0, C.ZC_ZONE_BAD_HANDLE
	}
	if !opened.writable {
		return 0, C.ZC_ZONE_READ_ONLY
	}
	info, err := opened.input.Stat()
	if err != nil {
		return 0, zoneOSError(err)
	}
	if !zoneFileUnchanged(info, opened.entry.Entry) {
		z.conflicted = true
		return 0, C.ZC_ZONE_CONFLICT
	}
	newSize, written, werr := writeZoneAt(opened.input, offset, data, opened.entry.Size, opened.entry.Name, opened.block, z.iv)
	if werr != nil {
		return 0, zoneOSError(werr)
	}
	if stInfo, err := opened.input.Stat(); err == nil {
		z.refreshNodeFromStatLocked(opened.entry, stInfo)
	} else {
		opened.entry.Size = newSize
	}
	return written, C.ZC_OK
}

func (z *mountedZone) truncateHandle(fileID uint64, size int64) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	opened, ok := z.files[fileID]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if !opened.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	info, err := opened.input.Stat()
	if err != nil {
		return zoneOSError(err)
	}
	if !zoneFileUnchanged(info, opened.entry.Entry) {
		z.conflicted = true
		return C.ZC_ZONE_CONFLICT
	}
	if err := truncateZoneFile(opened.input, opened.entry.Size, size, opened.entry.Name, opened.block, z.iv); err != nil {
		return zoneOSError(err)
	}
	if stInfo, err := opened.input.Stat(); err == nil {
		z.refreshNodeFromStatLocked(opened.entry, stInfo)
	} else {
		opened.entry.Size = size
	}
	return C.ZC_OK
}

func (z *mountedZone) truncatePath(relPath string, size int64) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	relPath, ok := normalizeZoneRelPath(relPath)
	if !ok {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(relPath) {
		return C.ZC_ZONE_PROTECTED
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	entry, exists := z.entries[relPath]
	if !exists {
		return C.ZC_ZONE_NOT_FOUND
	}
	if entry.Dir {
		return C.ZC_ZONE_IS_DIRECTORY
	}
	f, err := z.root.OpenFile(relPath, os.O_RDWR, 0)
	if err != nil {
		return zoneOSError(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return zoneOSError(err)
	}
	if !os.SameFile(info, entry.info) || !zoneFileUnchanged(info, entry.Entry) {
		z.conflicted = true
		return C.ZC_ZONE_CONFLICT
	}
	var block cipher.Block
	if !entry.excluded {
		block = z.block
	}
	if err := truncateZoneFile(f, entry.Size, size, entry.Name, block, z.iv); err != nil {
		return zoneOSError(err)
	}
	if stInfo, err := f.Stat(); err == nil {
		z.refreshNodeFromStatLocked(entry, stInfo)
	} else {
		entry.Size = size
	}
	return C.ZC_OK
}

func (z *mountedZone) mkdir(relPath string) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	relPath, ok := normalizeZoneRelPath(relPath)
	if !ok || relPath == "." {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(relPath) {
		return C.ZC_ZONE_PROTECTED
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	if _, exists := z.entries[relPath]; exists {
		return C.ZC_ZONE_EXISTS
	}
	parent := path.Dir(relPath)
	parentEntry, ok := z.entries[parent]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	if !parentEntry.Dir {
		return C.ZC_ZONE_NOT_DIRECTORY
	}
	if err := z.root.Mkdir(relPath, 0700); err != nil {
		return zoneOSError(err)
	}
	info, err := z.root.Lstat(relPath)
	var mod time.Time
	if err == nil {
		mod = info.ModTime()
	}
	entry := &mountedZoneEntry{
		Entry:     zed.Entry{Name: path.Base(relPath), Path: relPath, Dir: true, Modified: mod},
		info:      info,
		linkCount: 2,
	}
	z.entries[relPath] = entry
	parentEntry.linkCount++
	z.addChildLocked(parent, relPath)
	return C.ZC_OK
}

func (z *mountedZone) unlink(relPath string) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	relPath, ok := normalizeZoneRelPath(relPath)
	if !ok || relPath == "." {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(relPath) {
		return C.ZC_ZONE_PROTECTED
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	entry, exists := z.entries[relPath]
	if !exists {
		return C.ZC_ZONE_NOT_FOUND
	}
	if entry.Dir {
		return C.ZC_ZONE_IS_DIRECTORY
	}
	if err := z.root.Remove(relPath); err != nil {
		return zoneOSError(err)
	}
	entry.unlinked = true
	delete(z.entries, relPath)
	parent := path.Dir(relPath)
	z.removeChildLocked(parent, relPath)
	if parentEntry, ok := z.entries[parent]; ok {
		if pInfo, err := z.root.Stat(parent); err == nil {
			parentEntry.Modified = pInfo.ModTime()
		}
	}
	return C.ZC_OK
}

func (z *mountedZone) rmdir(relPath string) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	relPath, ok := normalizeZoneRelPath(relPath)
	if !ok || relPath == "." {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(relPath) {
		return C.ZC_ZONE_PROTECTED
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	entry, exists := z.entries[relPath]
	if !exists {
		return C.ZC_ZONE_NOT_FOUND
	}
	if !entry.Dir {
		return C.ZC_ZONE_NOT_DIRECTORY
	}
	if len(z.children[relPath]) != 0 {
		return C.ZC_ZONE_NOT_EMPTY
	}
	if err := z.root.Remove(relPath); err != nil {
		return zoneOSError(err)
	}
	entry.unlinked = true
	delete(z.entries, relPath)
	delete(z.children, relPath)
	parent := path.Dir(relPath)
	z.removeChildLocked(parent, relPath)
	if parentEntry, ok := z.entries[parent]; ok && parentEntry.linkCount > 2 {
		parentEntry.linkCount--
	}
	return C.ZC_OK
}

func (z *mountedZone) rename(oldPath, newPath string, noReplace bool) C.int {
	if !z.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	oldPath, ok1 := normalizeZoneRelPath(oldPath)
	newPath, ok2 := normalizeZoneRelPath(newPath)
	if !ok1 || !ok2 || oldPath == "." || newPath == "." {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(oldPath) || isProtectedZonePath(newPath) {
		return C.ZC_ZONE_PROTECTED
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if st := z.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	oldEntry, exists := z.entries[oldPath]
	if !exists {
		return C.ZC_ZONE_NOT_FOUND
	}
	if oldPath == newPath {
		return C.ZC_OK
	}
	newParent := path.Dir(newPath)
	newParentEntry, ok := z.entries[newParent]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	if !newParentEntry.Dir {
		return C.ZC_ZONE_NOT_DIRECTORY
	}
	if oldEntry.Dir && strings.HasPrefix(newPath, oldPath+"/") {
		return C.ZC_INVALID_ARGUMENT
	}

	// Reject moves across encryption exclusion rules BEFORE mutating anything.
	if !oldEntry.Dir {
		if oldEntry.excluded != zoneExcluded(z.excluded, newPath) {
			return C.ZC_ZONE_CROSS_EXCLUSION
		}
	} else {
		prefix := oldPath + "/"
		for p, node := range z.entries {
			if !node.Dir && strings.HasPrefix(p, prefix) {
				targetDesc := newPath + "/" + strings.TrimPrefix(p, prefix)
				if node.excluded != zoneExcluded(z.excluded, targetDesc) {
					return C.ZC_ZONE_CROSS_EXCLUSION
				}
			}
		}
	}

	newBase := path.Base(newPath)
	oldParent := path.Dir(oldPath)
	oldBase := path.Base(oldPath)
	caseOnly := oldParent == newParent && strings.EqualFold(oldBase, newBase)

	dstEntry, dstExists := z.entries[newPath]
	if dstExists && !caseOnly {
		if noReplace {
			return C.ZC_ZONE_EXISTS
		}
		if oldEntry.Dir && !dstEntry.Dir {
			return C.ZC_ZONE_NOT_DIRECTORY
		}
		if !oldEntry.Dir && dstEntry.Dir {
			return C.ZC_ZONE_IS_DIRECTORY
		}
		if dstEntry.Dir && len(z.children[newPath]) != 0 {
			return C.ZC_ZONE_NOT_EMPTY
		}
	}

	// Short encrypted files (1..15 bytes) bind their mask to the uppercase basename.
	needShortReencrypt := !oldEntry.Dir && !oldEntry.excluded &&
		oldEntry.Size > 0 && oldEntry.Size < aes.BlockSize &&
		!strings.EqualFold(oldBase, newBase)

	if needShortReencrypt {
		srcFile, err := z.root.OpenFile(oldPath, zoneReadFlags, 0)
		if err != nil {
			return zoneOSError(err)
		}
		ct := make([]byte, oldEntry.Size)
		if err := readZoneBytes(srcFile, ct, 0); err != nil {
			srcFile.Close()
			return zoneOSError(err)
		}
		srcFile.Close()
		newCT, err := reencryptZoneShortFile(ct, oldBase, newBase, z.block, z.iv)
		clear(ct)
		if err != nil {
			return zoneOSError(err)
		}
		tmpPath := path.Join(newParent, ".dezed-rn-"+rand.Text())
		tmpFile, err := z.root.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			clear(newCT)
			return zoneOSError(err)
		}
		_, werr := tmpFile.Write(newCT)
		clear(newCT)
		serr := tmpFile.Sync()
		cerr := tmpFile.Close()
		if werr != nil || serr != nil || cerr != nil {
			z.root.Remove(tmpPath)
			if werr != nil {
				return zoneOSError(werr)
			}
			if serr != nil {
				return zoneOSError(serr)
			}
			return zoneOSError(cerr)
		}
		if err := z.root.Rename(tmpPath, newPath); err != nil {
			z.root.Remove(tmpPath)
			return zoneOSError(err)
		}
		if err := z.root.Remove(oldPath); err != nil {
			return zoneOSError(err)
		}
		if newInfo, err := z.root.Lstat(newPath); err == nil {
			z.refreshNodeFromStatLocked(oldEntry, newInfo)
		}
		// Refresh any open file handles pointing to oldEntry so future reads/writes see the new backing file.
		for _, fh := range z.files {
			if fh.entry == oldEntry {
				flags := os.O_RDONLY
				if fh.writable {
					flags = os.O_RDWR
				}
				if reopened, rerr := z.root.OpenFile(newPath, flags, 0); rerr == nil {
					oldInput := fh.input
					fh.input = reopened
					oldInput.Close()
				}
			}
		}
	} else {
		if err := z.root.Rename(oldPath, newPath); err != nil {
			return zoneOSError(err)
		}
		if newInfo, err := z.root.Lstat(newPath); err == nil {
			z.refreshNodeFromStatLocked(oldEntry, newInfo)
		}
	}

	// Update in-memory tree index.
	if dstExists && dstEntry != oldEntry {
		dstEntry.unlinked = true
		delete(z.entries, newPath)
		z.removeChildLocked(newParent, newPath)
	}
	z.removeChildLocked(oldParent, oldPath)
	delete(z.entries, oldPath)
	oldEntry.Path = newPath
	oldEntry.Name = newBase
	z.entries[newPath] = oldEntry
	z.addChildLocked(newParent, newPath)

	if oldEntry.Dir {
		if oldParent != newParent {
			if oldParentEntry, ok := z.entries[oldParent]; ok && oldParentEntry.linkCount > 2 {
				oldParentEntry.linkCount--
			}
			newParentEntry.linkCount++
		}
		oldPrefix := oldPath + "/"
		newPrefix := newPath + "/"
		var moved []string
		for p := range z.entries {
			if strings.HasPrefix(p, oldPrefix) {
				moved = append(moved, p)
			}
		}
		for _, p := range moved {
			node := z.entries[p]
			delete(z.entries, p)
			nextP := newPrefix + strings.TrimPrefix(p, oldPrefix)
			node.Path = nextP
			z.entries[nextP] = node
		}
		var movedDirs []string
		for d := range z.children {
			if d == oldPath || strings.HasPrefix(d, oldPrefix) {
				movedDirs = append(movedDirs, d)
			}
		}
		for _, d := range movedDirs {
			kids := z.children[d]
			delete(z.children, d)
			for i, k := range kids {
				kids[i] = newPrefix + strings.TrimPrefix(k, oldPrefix)
			}
			nextD := newPath
			if d != oldPath {
				nextD = newPrefix + strings.TrimPrefix(d, oldPrefix)
			}
			z.children[nextD] = kids
		}
	}
	return C.ZC_OK
}

//export zc_zone_open
func zc_zone_open(request C.zc_zaf_request, handle *C.zc_zone_handle) C.int {
	return zc_zone_open_mode(request, C.ZC_ZONE_OPEN_READ_ONLY, handle)
}

//export zc_zone_open_mode
func zc_zone_open_mode(request C.zc_zaf_request, mode C.int, handle *C.zc_zone_handle) C.int {
	if handle == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*handle = 0
	if mode != C.ZC_ZONE_OPEN_READ_ONLY && mode != C.ZC_ZONE_OPEN_READ_WRITE {
		return C.ZC_INVALID_ARGUMENT
	}
	if request.archive_path == nil || *request.archive_path == 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	root, control, block, status := openAuthenticatedZone(request, C.GoString(request.archive_path))
	if status != C.ZC_OK {
		return status
	}
	zone, err := indexMountedZone(root, control, block, mode == C.ZC_ZONE_OPEN_READ_WRITE)
	if err != nil {
		root.Close()
		return archiveError(err)
	}
	id := nextZoneHandle.Add(1)
	mountedZones.Store(id, zone)
	*handle = C.zc_zone_handle(id)
	return C.ZC_OK
}

//export zc_zone_is_writable
func zc_zone_is_writable(handle C.zc_zone_handle, writable *C.int) C.int {
	if writable == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*writable = 0
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if zone.writable {
		*writable = 1
	}
	return C.ZC_OK
}

//export zc_zone_close
func zc_zone_close(handle C.zc_zone_handle) C.int {
	value, ok := mountedZones.LoadAndDelete(uint64(handle))
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone := value.(*mountedZone)
	zone.mu.Lock()
	defer zone.mu.Unlock()
	var closeErr error
	for _, file := range zone.files {
		if zone.writable && file.writable {
			_ = file.input.Sync()
		}
		if err := file.input.Close(); err != nil {
			closeErr = err
		}
	}
	if err := zone.root.Close(); err != nil {
		closeErr = err
	}
	zone.root = nil
	zone.block = nil
	zone.files = nil
	zone.dirs = nil
	if closeErr != nil {
		return C.ZC_INPUT_ERROR
	}
	return C.ZC_OK
}

//export zc_zone_stat
func zc_zone_stat(handle C.zc_zone_handle, name C.zc_zone_path, entry *C.zc_zone_entry) C.int {
	if name == nil || entry == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	indexed, ok := zone.entries[C.GoString(name)]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	setZoneEntry(entry, indexed)
	return C.ZC_OK
}

//export zc_zone_readdir
func zc_zone_readdir(handle C.zc_zone_handle, directory C.zc_zone_path, index C.size_t,
	name *C.char, capacity C.size_t, entry *C.zc_zone_entry) C.int {
	if directory == nil || name == nil || capacity == 0 || capacity > math.MaxInt || entry == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	dir := C.GoString(directory)
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	indexed, ok := zone.entries[dir]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	if !indexed.Dir {
		return C.ZC_ZONE_NOT_DIRECTORY
	}
	children := zone.children[dir]
	if index >= C.size_t(len(children)) {
		return C.ZC_ZONE_END
	}
	child := zone.entries[children[index]]
	if C.size_t(len(child.Name)) >= capacity {
		return C.ZC_ZONE_NAME_TOO_LONG
	}
	nameBytes := unsafe.Slice((*byte)(unsafe.Pointer(name)), len(child.Name)+1)
	copy(nameBytes, child.Name)
	nameBytes[len(child.Name)] = 0
	setZoneEntry(entry, child)
	return C.ZC_OK
}

//export zc_zone_dir_open
func zc_zone_dir_open(handle C.zc_zone_handle, directory C.zc_zone_path, output *C.zc_zone_dir) C.int {
	if output == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*output = 0
	if directory == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	dir := C.GoString(directory)
	zone.mu.Lock()
	defer zone.mu.Unlock()
	if zone.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	indexed, ok := zone.entries[dir]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	if !indexed.Dir {
		return C.ZC_ZONE_NOT_DIRECTORY
	}
	children := append([]string(nil), zone.children[dir]...)
	entries := make(map[string]mountedZoneEntry, len(children))
	for _, child := range children {
		entries[child] = *zone.entries[child]
	}
	id := nextZoneHandle.Add(1)
	zone.dirs[id] = mountedZoneDir{children: children, entries: entries}
	*output = C.zc_zone_dir(id)
	return C.ZC_OK
}

//export zc_zone_dir_read
func zc_zone_dir_read(handle C.zc_zone_handle, dir C.zc_zone_dir, index C.size_t,
	name *C.char, capacity C.size_t, entry *C.zc_zone_entry) C.int {
	if name == nil || capacity == 0 || capacity > math.MaxInt || entry == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	snapshot, ok := zone.dirs[uint64(dir)]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if index >= C.size_t(len(snapshot.children)) {
		return C.ZC_ZONE_END
	}
	child := snapshot.entries[snapshot.children[index]]
	if C.size_t(len(child.Name)) >= capacity {
		return C.ZC_ZONE_NAME_TOO_LONG
	}
	nameBytes := unsafe.Slice((*byte)(unsafe.Pointer(name)), len(child.Name)+1)
	copy(nameBytes, child.Name)
	nameBytes[len(child.Name)] = 0
	setZoneEntry(entry, &child)
	return C.ZC_OK
}

//export zc_zone_dir_close
func zc_zone_dir_close(handle C.zc_zone_handle, dir C.zc_zone_dir) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.Lock()
	defer zone.mu.Unlock()
	if _, ok := zone.dirs[uint64(dir)]; !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	delete(zone.dirs, uint64(dir))
	return C.ZC_OK
}

//export zc_zone_file_open
func zc_zone_file_open(handle C.zc_zone_handle, name C.zc_zone_path, output *C.zc_zone_file) C.int {
	return zc_zone_file_open_flags(handle, name, C.ZC_ZONE_FILE_READ, output)
}

//export zc_zone_file_open_flags
func zc_zone_file_open_flags(handle C.zc_zone_handle, name C.zc_zone_path, flags C.int, output *C.zc_zone_file) C.int {
	if output == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*output = 0
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	id, status := zone.fileOpen(C.GoString(name), int(flags))
	if status == C.ZC_OK {
		*output = C.zc_zone_file(id)
	}
	return status
}

//export zc_zone_file_stat
func zc_zone_file_stat(handle C.zc_zone_handle, file C.zc_zone_file, entry *C.zc_zone_entry) C.int {
	if entry == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	opened, ok := zone.files[uint64(file)]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	setZoneEntry(entry, opened.entry)
	return C.ZC_OK
}

//export zc_zone_file_close
func zc_zone_file_close(handle C.zc_zone_handle, file C.zc_zone_file) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.Lock()
	defer zone.mu.Unlock()
	opened, ok := zone.files[uint64(file)]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	delete(zone.files, uint64(file))
	if opened.entry.openCount > 0 {
		opened.entry.openCount--
	}
	if err := opened.input.Close(); err != nil {
		return C.ZC_INPUT_ERROR
	}
	return C.ZC_OK
}

//export zc_zone_read
func zc_zone_read(handle C.zc_zone_handle, file C.zc_zone_file, offset C.int64_t,
	output unsafe.Pointer, capacity C.size_t, bytesRead *C.size_t) C.int {
	if bytesRead == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*bytesRead = 0
	if offset < 0 || capacity > math.MaxInt || (output == nil && capacity != 0) {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	opened, ok := zone.files[uint64(file)]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	info, err := opened.input.Stat()
	if err != nil {
		return C.ZC_INPUT_ERROR
	}
	if !zoneFileUnchanged(info, opened.entry.Entry) {
		return C.ZC_ZONE_STALE
	}
	buffer := unsafe.Slice((*byte)(output), int(capacity))
	n, readErr := readZoneAt(opened.input, buffer, int64(offset), opened.entry.Size, opened.entry.Name, opened.block, zone.iv)
	info, err = opened.input.Stat()
	if err == nil && !zoneFileUnchanged(info, opened.entry.Entry) {
		clear(buffer)
		return C.ZC_ZONE_STALE
	}
	if readErr != nil || err != nil {
		clear(buffer)
		return C.ZC_INPUT_ERROR
	}
	*bytesRead = C.size_t(n)
	return C.ZC_OK
}

//export zc_zone_write
func zc_zone_write(handle C.zc_zone_handle, file C.zc_zone_file, offset C.int64_t,
	input C.zc_zone_input, length C.size_t, bytesWritten *C.size_t) C.int {
	if bytesWritten == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*bytesWritten = 0
	if offset < 0 || length > math.MaxInt || (input == nil && length != 0) {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	data := unsafe.Slice((*byte)(input), int(length))
	n, status := zone.writeFile(uint64(file), int64(offset), data)
	if status == C.ZC_OK {
		*bytesWritten = C.size_t(n)
	}
	return status
}

//export zc_zone_file_truncate
func zc_zone_file_truncate(handle C.zc_zone_handle, file C.zc_zone_file, size C.int64_t) C.int {
	if size < 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.truncateHandle(uint64(file), int64(size))
}

//export zc_zone_truncate
func zc_zone_truncate(handle C.zc_zone_handle, name C.zc_zone_path, size C.int64_t) C.int {
	if name == nil || size < 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.truncatePath(C.GoString(name), int64(size))
}

//export zc_zone_file_flush
func zc_zone_file_flush(handle C.zc_zone_handle, file C.zc_zone_file) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	opened, ok := zone.files[uint64(file)]
	if !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if zone.writable && opened.writable {
		if err := opened.input.Sync(); err != nil {
			return zoneOSError(err)
		}
	}
	return C.ZC_OK
}

//export zc_zone_file_sync
func zc_zone_file_sync(handle C.zc_zone_handle, file C.zc_zone_file) C.int {
	return zc_zone_file_flush(handle, file)
}

//export zc_zone_mkdir
func zc_zone_mkdir(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.mkdir(C.GoString(name))
}

//export zc_zone_unlink
func zc_zone_unlink(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.unlink(C.GoString(name))
}

//export zc_zone_rmdir
func zc_zone_rmdir(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.rmdir(C.GoString(name))
}

//export zc_zone_rename
func zc_zone_rename(handle C.zc_zone_handle, oldName C.zc_zone_path, newName C.zc_zone_path, flags C.int) C.int {
	if oldName == nil || newName == nil || (flags & ^C.ZC_ZONE_RENAME_NOREPLACE) != 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return zone.rename(C.GoString(oldName), C.GoString(newName), (flags&C.ZC_ZONE_RENAME_NOREPLACE) != 0)
}

//export zc_zone_set_times
func zc_zone_set_times(handle C.zc_zone_handle, name C.zc_zone_path,
	modifiedSeconds C.int64_t, modifiedNanoseconds C.int32_t) C.int {
	if name == nil || modifiedNanoseconds < 0 || modifiedNanoseconds >= 1000000000 {
		return C.ZC_INVALID_ARGUMENT
	}
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if !zone.writable {
		return C.ZC_ZONE_READ_ONLY
	}
	relPath, ok := normalizeZoneRelPath(C.GoString(name))
	if !ok {
		return C.ZC_INVALID_ARGUMENT
	}
	if isProtectedZonePath(relPath) {
		return C.ZC_ZONE_PROTECTED
	}
	zone.mu.Lock()
	defer zone.mu.Unlock()
	if st := zone.checkControlLocked(); st != C.ZC_OK {
		return st
	}
	entry, exists := zone.entries[relPath]
	if !exists {
		return C.ZC_ZONE_NOT_FOUND
	}
	targetTime := time.Unix(int64(modifiedSeconds), int64(modifiedNanoseconds))
	if err := zone.root.Chtimes(relPath, targetTime, targetTime); err != nil {
		return zoneOSError(err)
	}
	if info, err := zone.root.Lstat(relPath); err == nil {
		zone.refreshNodeFromStatLocked(entry, info)
	} else {
		entry.Modified = targetTime
	}
	return C.ZC_OK
}

//export zc_zone_sync
func zc_zone_sync(handle C.zc_zone_handle) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	if !zone.writable {
		return C.ZC_OK
	}
	zone.mu.Lock()
	defer zone.mu.Unlock()
	if zone.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	var firstErr error
	for _, fh := range zone.files {
		if fh.writable {
			if err := fh.input.Sync(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return zoneOSError(firstErr)
	}
	return C.ZC_OK
}
