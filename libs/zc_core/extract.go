package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"crypto/rand"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"github.com/go-fde/zed"
)

//export zc_extract
func zc_extract(request C.zc_extract_request) C.int {
	if request.output_directory == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	outputDirectory := C.GoString(request.output_directory)
	if outputDirectory == "" {
		return C.ZC_INVALID_ARGUMENT
	}
	archive, status := openArchive(request.archive_path, request.password, request.password_length)
	if status != C.ZC_OK {
		return status
	}
	defer archive.Close()
	return extract(archive, outputDirectory)
}

func openArchive(archivePath, password *C.char, passwordLength C.size_t) (*zed.Archive, C.int) {
	secret, valid := borrowedPassword(password, passwordLength)
	if archivePath == nil || !valid {
		return nil, C.ZC_INVALID_ARGUMENT
	}
	name := C.GoString(archivePath)
	if name == "" {
		return nil, C.ZC_INVALID_ARGUMENT
	}
	if isZoneSource(name) {
		return nil, C.ZC_UNSUPPORTED
	}
	archive, err := zed.OpenFile(name, secret)
	return archive, archiveError(err)
}

func borrowedPassword(password *C.char, length C.size_t) (string, bool) {
	if length > math.MaxInt || (password == nil && length != 0) {
		return "", false
	}
	return unsafe.String((*byte)(unsafe.Pointer(password)), int(length)), true
}

func archiveError(err error) C.int {
	var pathError *os.PathError
	switch {
	case err == nil:
		return C.ZC_OK
	case errors.Is(err, zed.ErrPassword):
		return C.ZC_WRONG_PASSWORD
	case errors.Is(err, zed.ErrNoAccess):
		return C.ZC_NO_MATCHING_ACCESS
	case errors.Is(err, zed.ErrUnsupported):
		return C.ZC_UNSUPPORTED
	case errors.As(err, &pathError):
		return C.ZC_INPUT_ERROR
	default:
		return C.ZC_INVALID_ARCHIVE
	}
}

func extract(archive *zed.Archive, outputDirectory string) C.int {
	entries := archive.Entries()
	for _, entry := range entries {
		if !validOutputName(entry.Name) {
			return C.ZC_INVALID_ARCHIVE
		}
	}
	if err := os.MkdirAll(outputDirectory, 0700); err != nil {
		return C.ZC_OUTPUT_ERROR
	}
	directory, err := os.OpenRoot(outputDirectory)
	if err != nil {
		return C.ZC_OUTPUT_ERROR
	}
	defer directory.Close()
	return publishEntries(directory, entries, func(i int) (string, C.int) {
		entry := &entries[i]
		contents, err := archive.Open(entry)
		if err != nil {
			return "", C.ZC_INVALID_ARCHIVE
		}
		defer contents.Close()
		return stageFile(directory, entry.Path, func(output *os.File) C.int {
			if _, err := io.Copy(output, contents); err != nil {
				return C.ZC_EXTRACTION_ERROR
			}
			return C.ZC_OK
		})
	})
}

func validOutputName(name string) bool {
	return name != "." && filepath.IsLocal(name) && !strings.ContainsAny(name, "/\\:\x00") &&
		(filepath.Separator != '\\' || strings.TrimRight(name, ". ") == name)
}

func publishEntries(directory *os.Root, entries []zed.Entry, stage func(int) (string, C.int)) C.int {
	if status := prepareDestination(directory, entries); status != C.ZC_OK {
		return status
	}
	temporary := make([]string, len(entries))
	defer func() {
		for _, name := range temporary {
			if name != "" {
				directory.Remove(name)
			}
		}
	}()

	// Stage all payloads before exposing any file at its final name.
	for i := range entries {
		if entries[i].Dir {
			continue
		}
		var status C.int
		temporary[i], status = stage(i)
		if status != C.ZC_OK {
			return status
		}
	}
	for i, name := range temporary {
		if name == "" {
			continue
		}
		// Link publishes a completed file atomically and refuses replacement.
		err := directory.Link(name, entries[i].Path)
		if errors.Is(err, os.ErrExist) {
			return C.ZC_OUTPUT_EXISTS
		}
		if err != nil {
			return C.ZC_OUTPUT_ERROR
		}
	}
	return C.ZC_OK
}

func prepareDestination(directory *os.Root, entries []zed.Entry) C.int {
	var directories []string
	for _, entry := range entries {
		if entry.Dir {
			directories = append(directories, entry.Path)
		}
	}
	// Check parents before their descendants, regardless of catalog order.
	slices.Sort(directories)
	missing := directories[:0]
	for _, name := range directories {
		info, err := directory.Lstat(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			missing = append(missing, name)
		case err != nil:
			return C.ZC_OUTPUT_ERROR
		case !info.IsDir():
			return C.ZC_OUTPUT_EXISTS
		}
	}
	for _, entry := range entries {
		if entry.Dir {
			continue
		}
		_, err := directory.Lstat(entry.Path)
		if err == nil {
			return C.ZC_OUTPUT_EXISTS
		}
		if !errors.Is(err, os.ErrNotExist) {
			return C.ZC_OUTPUT_ERROR
		}
	}
	for _, name := range missing {
		err := directory.Mkdir(name, 0700)
		if errors.Is(err, os.ErrExist) {
			return C.ZC_OUTPUT_EXISTS
		}
		if err != nil {
			return C.ZC_OUTPUT_ERROR
		}
	}
	return C.ZC_OK
}

func stageFile(directory *os.Root, name string, write func(*os.File) C.int) (string, C.int) {
	temporaryName := path.Join(path.Dir(name), ".dezed-"+rand.Text())
	output, err := directory.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", C.ZC_OUTPUT_ERROR
	}

	status := write(output)
	closeError := output.Close()
	if status != C.ZC_OK {
		return temporaryName, status
	}
	if closeError != nil {
		return temporaryName, C.ZC_OUTPUT_ERROR
	}
	return temporaryName, C.ZC_OK
}

func main() {}
