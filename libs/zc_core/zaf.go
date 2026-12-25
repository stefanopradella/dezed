package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"bytes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"unsafe"

	"github.com/go-fde/zed"
)

func loadZAF(path *C.char) (*zed.ZAF, C.int) {
	if path == nil || *path == 0 {
		return nil, C.ZC_INVALID_ARGUMENT
	}
	f, err := os.OpenFile(C.GoString(path), zoneReadFlags, 0)
	if err != nil {
		return nil, C.ZC_INVALID_KEYFILE
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return nil, C.ZC_INVALID_KEYFILE
	}
	keyFile, err := zed.ReadZAF(f)
	if err != nil {
		return nil, C.ZC_INVALID_KEYFILE
	}
	return keyFile, C.ZC_OK
}

func zafScope(info zed.ZAFInfo) [sha256.Size]byte {
	data := append([]byte("zaf-v1\x00"), info.ID[:]...)
	data = append(data, x509.MarshalPKCS1PublicKey(info.PublicKey)...)
	return sha256.Sum256(data)
}

func matchZAF(source string, public *rsa.PublicKey) C.int {
	if isZoneSource(source) {
		control, err := readZoneControl(source)
		if err != nil {
			return archiveError(err)
		}
		return archiveError(control.matchZAF(public))
	}
	info, err := zed.InspectFile(source)
	if err != nil {
		return archiveError(err)
	}
	return matchArchiveZAF(info, public)
}

func matchArchiveZAF(info zed.Info, public *rsa.PublicKey) C.int {
	for _, user := range info.Users {
		if user.PublicKey != nil && public.Equal(user.PublicKey) {
			return C.ZC_OK
		}
	}
	return C.ZC_NO_MATCHING_ACCESS
}

//export zc_zaf_prepare
func zc_zaf_prepare(request C.zc_zaf_request, scope *C.uchar) C.int {
	if scope == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	keyFile, status := loadZAF(request.zaf_path)
	if status != C.ZC_OK {
		return status
	}
	info := keyFile.Info()
	if request.archive_path != nil {
		if status := matchZAF(C.GoString(request.archive_path), info.PublicKey); status != C.ZC_OK {
			return status
		}
	}
	identity := zafScope(info)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(scope)), C.ZC_ZAF_SCOPE_SIZE), identity[:])
	return C.ZC_OK
}

func unlockZAF(request C.zc_zaf_request, zone *zoneControl) (*rsa.PrivateKey, C.int) {
	password, valid := borrowedPassword(request.password, request.password_length)
	if !valid {
		return nil, C.ZC_INVALID_ARGUMENT
	}
	keyFile, status := loadZAF(request.zaf_path)
	if status != C.ZC_OK {
		return nil, status
	}
	info := keyFile.Info()
	if request.scope != nil {
		identity := zafScope(info)
		if !bytes.Equal(unsafe.Slice((*byte)(unsafe.Pointer(request.scope)), C.ZC_ZAF_SCOPE_SIZE), identity[:]) {
			return nil, C.ZC_INVALID_KEYFILE
		}
	}
	if zone != nil {
		if err := zone.matchZAF(info.PublicKey); err != nil {
			return nil, archiveError(err)
		}
	} else if request.scope == nil && request.archive_path != nil {
		if status := matchZAF(C.GoString(request.archive_path), info.PublicKey); status != C.ZC_OK {
			return nil, status
		}
	}
	private, err := keyFile.Unlock(password)
	if errors.Is(err, zed.ErrPassword) {
		return nil, C.ZC_WRONG_PASSWORD
	}
	if err != nil {
		return nil, C.ZC_INVALID_KEYFILE
	}
	return private, C.ZC_OK
}

func clearPrivateKey(key *rsa.PrivateKey) {
	clearInt := func(value *big.Int) {
		if value != nil {
			clear(value.Bits())
		}
	}
	clearInt(key.D)
	for _, prime := range key.Primes {
		clearInt(prime)
	}
	clearInt(key.Precomputed.Dp)
	clearInt(key.Precomputed.Dq)
	clearInt(key.Precomputed.Qinv)
	for _, value := range key.Precomputed.CRTValues {
		clearInt(value.Exp)
		clearInt(value.Coeff)
		clearInt(value.R)
	}
}

func openZAFArchive(request C.zc_zaf_request) (*zed.Archive, C.int) {
	if request.archive_path == nil || *request.archive_path == 0 {
		return nil, C.ZC_INVALID_ARGUMENT
	}
	key, status := unlockZAF(request, nil)
	if status != C.ZC_OK {
		return nil, status
	}
	defer clearPrivateKey(key)
	archive, err := zed.OpenFileWithKey(C.GoString(request.archive_path), key)
	return archive, archiveError(err)
}

func inspectZoneWithZAF(path string, zafPath *C.char) (zoneControl, C.int) {
	control, err := readZoneControl(path)
	if err != nil {
		return zoneControl{}, archiveError(err)
	}
	keyFile, status := loadZAF(zafPath)
	if status != C.ZC_OK {
		return zoneControl{}, status
	}
	return control, archiveError(control.matchZAF(keyFile.Info().PublicKey))
}

func openAuthenticatedZone(request C.zc_zaf_request, path string) (*os.Root, zoneControl, cipher.Block, C.int) {
	root, err := openZoneRoot(path)
	if err != nil {
		return nil, zoneControl{}, nil, C.ZC_INPUT_ERROR
	}
	control, err := readZoneControlAt(root)
	if err != nil {
		root.Close()
		return nil, zoneControl{}, nil, archiveError(err)
	}
	key, status := unlockZAF(request, &control)
	if status != C.ZC_OK {
		root.Close()
		return nil, zoneControl{}, nil, status
	}
	block, status := authenticateZone(control, key)
	clearPrivateKey(key)
	if status != C.ZC_OK {
		root.Close()
		return nil, zoneControl{}, nil, status
	}
	return root, control, block, C.ZC_OK
}

func extractZoneWithZAF(request C.zc_zaf_request, path, destination string, overwrite bool) C.int {
	root, control, block, status := openAuthenticatedZone(request, path)
	if status != C.ZC_OK {
		return status
	}
	defer root.Close()
	return exportZone(root, control, block, destination, overwrite)
}

//export zc_extract_with_zaf
func zc_extract_with_zaf(request C.zc_zaf_request) C.int {
	return zc_extract_with_zaf_options(request, 0)
}

//export zc_extract_with_zaf_options
func zc_extract_with_zaf_options(request C.zc_zaf_request, overwrite C.int) C.int {
	if request.output_directory == nil || *request.output_directory == 0 {
		return C.ZC_INVALID_ARGUMENT
	}
	if name := C.GoString(request.archive_path); isZoneSource(name) {
		return extractZoneWithZAF(request, name, C.GoString(request.output_directory), overwrite != 0)
	}
	archive, status := openZAFArchive(request)
	if status != C.ZC_OK {
		return status
	}
	defer archive.Close()
	return extract(archive, C.GoString(request.output_directory), overwrite != 0)
}

//export zc_info_with_zaf
func zc_info_with_zaf(request C.zc_zaf_request, redact C.int, report **C.char) C.int {
	if report == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*report = nil
	name := C.GoString(request.archive_path)
	if name == "" {
		return C.ZC_INVALID_ARGUMENT
	}
	if isZoneSource(name) {
		control, status := inspectZoneWithZAF(name, request.zaf_path)
		if status != C.ZC_OK {
			return status
		}
		*report = C.CString(formatZoneInfo(control, redact != 0))
		return C.ZC_OK
	}
	if request.password == nil && request.password_length == 0 {
		keyFile, status := loadZAF(request.zaf_path)
		if status != C.ZC_OK {
			return status
		}
		info, err := zed.InspectFile(name)
		if err != nil {
			return archiveError(err)
		}
		if status := matchArchiveZAF(info, keyFile.Info().PublicKey); status != C.ZC_OK {
			return status
		}
		*report = C.CString(formatArchiveInfo(info, redact != 0))
		return C.ZC_OK
	}
	archive, status := openZAFArchive(request)
	if status != C.ZC_OK {
		return status
	}
	defer archive.Close()
	*report = C.CString(formatArchiveInfo(archive.Info(), redact != 0))
	return C.ZC_OK
}

//export zc_zaf_verify
func zc_zaf_verify(request C.zc_zaf_request) C.int {
	key, status := unlockZAF(request, nil)
	if key != nil {
		clearPrivateKey(key)
	}
	return status
}

//export zc_zaf_info
func zc_zaf_info(request C.zc_zaf_request, redact C.int, report **C.char) C.int {
	if report == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*report = nil
	keyFile, status := loadZAF(request.zaf_path)
	if status != C.ZC_OK {
		return status
	}
	info := keyFile.Info()
	name, created := "[redacted]", "[redacted]"
	if redact == 0 {
		name, created = displayText(info.Name), "Unknown"
		if !info.Created.IsZero() {
			created = info.Created.Local().Format("Monday, January 2, 2006, 3:04:05 PM MST")
		}
	}
	var text strings.Builder
	fmt.Fprintf(&text, "ZAF access file information\nName: %s\nPublic key: RSA - %d bits\nCreated on: %s\n\n", name, info.PublicKey.N.BitLen(), created)
	text.WriteString("Accesses to this key file\n")
	writeAccessRows(&text, info.Users, redact != 0)
	*report = C.CString(text.String())
	return C.ZC_OK
}
