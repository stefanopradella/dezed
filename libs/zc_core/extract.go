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
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/go-fde/zed"
)

//export zc_extract
func zc_extract(request C.zc_extract_request) C.int {
	if request.archive_path == nil || request.output_directory == nil ||
		request.password_length > math.MaxInt || (request.password == nil && request.password_length != 0) {
		return C.ZC_INVALID_ARGUMENT
	}
	archivePath := C.GoString(request.archive_path)
	outputDirectory := C.GoString(request.output_directory)
	if archivePath == "" || outputDirectory == "" {
		return C.ZC_INVALID_ARGUMENT
	}
	// Borrow the caller's password buffer for the synchronous extraction call.
	password := unsafe.String((*byte)(unsafe.Pointer(request.password)), int(request.password_length))
	return extract(archivePath, password, outputDirectory)
}

func extract(archivePath, password, outputDirectory string) C.int {
	archive, err := zed.OpenFile(archivePath, password)
	if err != nil {
		var pathError *os.PathError
		switch {
		case errors.Is(err, zed.ErrPassword):
			return C.ZC_WRONG_PASSWORD
		case errors.Is(err, zed.ErrUnsupported):
			return C.ZC_UNSUPPORTED
		case errors.As(err, &pathError):
			return C.ZC_INPUT_ERROR
		default:
			return C.ZC_INVALID_ARCHIVE
		}
	}
	defer archive.Close()

	entries := archive.Entries()
	if len(entries) != 1 || entries[0].Dir {
		return C.ZC_UNSUPPORTED
	}
	name := entries[0].Path
	if name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, "/\\:\x00") {
		return C.ZC_INVALID_ARCHIVE
	}
	contents, err := archive.Open(&entries[0])
	if err != nil {
		return C.ZC_INVALID_ARCHIVE
	}
	defer contents.Close()

	directory, err := os.OpenRoot(outputDirectory)
	if err != nil {
		return C.ZC_OUTPUT_ERROR
	}
	defer directory.Close()

	temporaryName := ".dezed-" + rand.Text()
	output, err := directory.OpenFile(temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return C.ZC_OUTPUT_ERROR
	}
	defer directory.Remove(temporaryName)

	_, readWriteError := io.Copy(output, contents)
	closeError := output.Close()
	if readWriteError != nil {
		return C.ZC_EXTRACTION_ERROR
	}
	if closeError != nil {
		return C.ZC_OUTPUT_ERROR
	}
	// Publish the completed file atomically and leave any existing name in place.
	err = directory.Link(temporaryName, name)
	if errors.Is(err, os.ErrExist) {
		return C.ZC_OUTPUT_EXISTS
	}
	if err != nil {
		return C.ZC_OUTPUT_ERROR
	}
	return C.ZC_OK
}

func main() {}
