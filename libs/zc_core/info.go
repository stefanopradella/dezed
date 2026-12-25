package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/go-fde/zed"
)

//export zc_info
func zc_info(request C.zc_info_request, report **C.char) C.int {
	if report == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*report = nil
	name := C.GoString(request.archive_path)
	if name == "" {
		return C.ZC_INVALID_ARGUMENT
	}
	if isZoneSource(name) {
		control, err := readZoneControl(name)
		if err != nil {
			return archiveError(err)
		}
		*report = C.CString(formatZoneInfo(control, request.redact != 0))
		return C.ZC_OK
	}
	if request.password == nil && request.password_length == 0 {
		info, err := zed.InspectFile(name)
		if err != nil {
			return archiveError(err)
		}
		*report = C.CString(formatArchiveInfo(info, request.redact != 0))
		return C.ZC_OK
	}
	archive, status := openArchive(request.archive_path, request.password, request.password_length)
	if status != C.ZC_OK {
		return status
	}
	defer archive.Close()
	*report = C.CString(formatArchiveInfo(archive.Info(), request.redact != 0))
	return C.ZC_OK
}

func formatArchiveInfo(info zed.Info, redact bool) string {
	var encryption string
	switch info.EncryptionMode {
	case 103:
		encryption = "AES-CBC-STREAM"
	case 104:
		encryption = "AES-CBC-CTS"
	default:
		encryption = fmt.Sprintf("Unknown mode %d", info.EncryptionMode)
	}
	format := displayText(info.Version)
	switch info.Version {
	case "0100":
		format = "v1"
	case "0200":
		format = "v2"
	}

	creator, created := "[redacted]", "[redacted]"
	if !redact {
		creator = displayText(info.CreatedWith)
		// This identifier is displayed as ZoneCentral 0.83.10 in the vendor's properties window.
		if strings.EqualFold(info.CreatedWith, "{00000010-A830-4CA8-8868-36F59DEFD14D}") {
			creator = "ZoneCentral 0.83.10"
		}
		created = "Unknown"
		if !info.Created.IsZero() {
			created = info.Created.Local().Format("Monday, January 2, 2006, 3:04:05 PM MST")
		}
	}

	var text strings.Builder
	fmt.Fprintf(&text, "Encrypted container information\nEncryption: %s - %d bits\n", encryption, info.KeyBytes*8)
	fmt.Fprintf(&text, "Created by: %s (Format %s)\nCreated on: %s\n\n", creator, format, created)
	text.WriteString("Accesses to this encrypted container\n")
	writeAccessRows(&text, info.Users, redact)
	return text.String()
}

func writeAccessRows(text *strings.Builder, users []zed.User, redact bool) {
	for _, user := range users {
		label := "[redacted]"
		if !redact {
			name := user.Login
			if user.KeyFile != "" {
				name = user.KeyFile
			}
			label = displayText(name)
		}
		method := user.Method
		switch method {
		case "rsa":
			method = "RSA key"
		case "zaf":
			method = "ZAF reference"
		}
		fmt.Fprintf(text, "  %s (%s)\n", label, method)
	}
}

func displayText(value string) string {
	if value == "" {
		return "Unknown"
	}
	// Keep untrusted labels on one line and escape terminal control characters.
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}
