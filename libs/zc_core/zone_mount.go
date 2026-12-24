package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io/fs"
	"math"
	"os"
	"path"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/go-fde/zed"
)

type mountedZoneEntry struct {
	zed.Entry
	info      fs.FileInfo
	linkCount uint64
}

type mountedZoneFile struct {
	input *os.File
	entry mountedZoneEntry
	block cipher.Block
}

type mountedZoneDir struct {
	children []string
	entries  map[string]mountedZoneEntry
}

type mountedZone struct {
	entries  map[string]mountedZoneEntry
	children map[string][]string
	iv       [aes.BlockSize]byte
	excluded []zoneException

	// Keep the source and open files alive across concurrent read callbacks.
	mu    sync.RWMutex
	root  *os.Root
	block cipher.Block
	files map[uint64]mountedZoneFile
	dirs  map[uint64]mountedZoneDir
}

var mountedZones sync.Map // uint64 -> *mountedZone
var nextZoneHandle atomic.Uint64

func indexMountedZone(root *os.Root, control zoneControl, block cipher.Block) (*mountedZone, error) {
	entries, err := listZoneFiles(root, control)
	if err != nil {
		return nil, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	zone := &mountedZone{
		entries:  make(map[string]mountedZoneEntry, len(entries)+1),
		children: make(map[string][]string),
		iv:       control.iv,
		excluded: control.exceptions,
		root:     root,
		block:    block,
		files:    make(map[uint64]mountedZoneFile),
		dirs:     make(map[uint64]mountedZoneDir),
	}
	zone.entries["."] = mountedZoneEntry{Entry: zed.Entry{Path: ".", Dir: true, Modified: rootInfo.ModTime()}, linkCount: 2}
	for _, entry := range entries {
		parent := path.Dir(entry.Path)
		indexed := mountedZoneEntry{Entry: entry, linkCount: 1}
		if entry.Dir {
			indexed.linkCount = 2
			parentEntry := zone.entries[parent]
			parentEntry.linkCount++
			zone.entries[parent] = parentEntry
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

func setZoneEntry(output *C.zc_zone_entry, entry mountedZoneEntry) {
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

//export zc_zone_open
func zc_zone_open(request C.zc_zaf_request, handle *C.zc_zone_handle) C.int {
	if handle == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*handle = 0
	if request.archive_path == nil || *request.archive_path == 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	root, control, block, status := openAuthenticatedZone(request, C.GoString(request.archive_path))
	if status != C.ZC_OK {
		return status
	}
	zone, err := indexMountedZone(root, control, block)
	if err != nil {
		root.Close()
		return archiveError(err)
	}
	id := nextZoneHandle.Add(1)
	mountedZones.Store(id, zone)
	*handle = C.zc_zone_handle(id)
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

//export zc_zone_file_open
func zc_zone_file_open(handle C.zc_zone_handle, name C.zc_zone_path, output *C.zc_zone_file) C.int {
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
	entry, ok := zone.entries[C.GoString(name)]
	if !ok {
		return C.ZC_ZONE_NOT_FOUND
	}
	if entry.Dir {
		return C.ZC_ZONE_IS_DIRECTORY
	}
	zone.mu.Lock()
	defer zone.mu.Unlock()
	if zone.root == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	input, info, err := openZoneFile(zone.root, entry.Path)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, zed.ErrFormat):
			return C.ZC_ZONE_STALE
		case errors.Is(err, fs.ErrPermission):
			return C.ZC_ZONE_ACCESS_DENIED
		default:
			return C.ZC_INPUT_ERROR
		}
	}
	if !os.SameFile(info, entry.info) || !zoneFileUnchanged(info, entry.Entry) {
		input.Close()
		return C.ZC_ZONE_STALE
	}
	var block cipher.Block
	if !zoneExcluded(zone.excluded, entry.Path) {
		block = zone.block
	}
	id := nextZoneHandle.Add(1)
	zone.files[id] = mountedZoneFile{input, entry, block}
	*output = C.zc_zone_file(id)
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

//export zc_zone_open_mode
func zc_zone_open_mode(request C.zc_zaf_request, mode C.int, handle *C.zc_zone_handle) C.int {
	if handle == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*handle = 0
	if mode == C.ZC_ZONE_OPEN_READ_ONLY {
		return zc_zone_open(request, handle)
	}
	if mode == C.ZC_ZONE_OPEN_READ_WRITE {
		return C.ZC_UNSUPPORTED
	}
	return C.ZC_INVALID_ARGUMENT
}

//export zc_zone_is_writable
func zc_zone_is_writable(handle C.zc_zone_handle, writable *C.int) C.int {
	if writable == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*writable = 0
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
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
		entries[child] = zone.entries[child]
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
	setZoneEntry(entry, child)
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

//export zc_zone_file_open_flags
func zc_zone_file_open_flags(handle C.zc_zone_handle, name C.zc_zone_path, flags C.int, output *C.zc_zone_file) C.int {
	if output == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*output = 0
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	if (flags & (C.ZC_ZONE_FILE_WRITE | C.ZC_ZONE_FILE_CREATE | C.ZC_ZONE_FILE_TRUNCATE | C.ZC_ZONE_FILE_EXCL)) != 0 {
		if lookupMountedZone(handle) == nil {
			return C.ZC_ZONE_BAD_HANDLE
		}
		return C.ZC_ZONE_READ_ONLY
	}
	return zc_zone_file_open(handle, name, output)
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
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	_ = file
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_file_truncate
func zc_zone_file_truncate(handle C.zc_zone_handle, file C.zc_zone_file, size C.int64_t) C.int {
	if size < 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	_ = file
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_truncate
func zc_zone_truncate(handle C.zc_zone_handle, name C.zc_zone_path, size C.int64_t) C.int {
	if name == nil || size < 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_file_flush
func zc_zone_file_flush(handle C.zc_zone_handle, file C.zc_zone_file) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	if _, ok := zone.files[uint64(file)]; !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_OK
}

//export zc_zone_file_sync
func zc_zone_file_sync(handle C.zc_zone_handle, file C.zc_zone_file) C.int {
	zone := lookupMountedZone(handle)
	if zone == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	zone.mu.RLock()
	defer zone.mu.RUnlock()
	if _, ok := zone.files[uint64(file)]; !ok {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_OK
}

//export zc_zone_mkdir
func zc_zone_mkdir(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_unlink
func zc_zone_unlink(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_rmdir
func zc_zone_rmdir(handle C.zc_zone_handle, name C.zc_zone_path) C.int {
	if name == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_rename
func zc_zone_rename(handle C.zc_zone_handle, oldName C.zc_zone_path, newName C.zc_zone_path, flags C.int) C.int {
	if oldName == nil || newName == nil || (flags & ^C.ZC_ZONE_RENAME_NOREPLACE) != 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_set_times
func zc_zone_set_times(handle C.zc_zone_handle, name C.zc_zone_path,
	modifiedSeconds C.int64_t, modifiedNanoseconds C.int32_t) C.int {
	if name == nil || modifiedNanoseconds < 0 || modifiedNanoseconds >= 1000000000 {
		return C.ZC_INVALID_ARGUMENT
	}
	_ = modifiedSeconds
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_ZONE_READ_ONLY
}

//export zc_zone_sync
func zc_zone_sync(handle C.zc_zone_handle) C.int {
	if lookupMountedZone(handle) == nil {
		return C.ZC_ZONE_BAD_HANDLE
	}
	return C.ZC_OK
}
