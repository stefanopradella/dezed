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
