package main

// #cgo CFLAGS: -I${SRCDIR}/include
// #include "zc_core.h"
import "C"

import (
	"fmt"
	"strconv"
	"strings"
)

//export zc_info
func zc_info(request C.zc_info_request, report **C.char) C.int {
	if report == nil {
		return C.ZC_INVALID_ARGUMENT
	}
	*report = nil
	archive, status := openArchive(request.archive_path, request.password, request.password_length)
	if status != C.ZC_OK {
		return status
	}
	defer archive.Close()
	info := archive.Info()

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
	if request.redact == 0 {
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
	for _, user := range info.Users {
		label := "[redacted]"
		if request.redact == 0 {
			label = displayText(user.Login)
		}
		method := user.Method
		if method == "rsa" {
			method = "RSA key"
		}
		fmt.Fprintf(&text, "  %s (%s)\n", label, method)
	}
	*report = C.CString(text.String())
	return C.ZC_OK
}

func displayText(value string) string {
	if value == "" {
		return "Unknown"
	}
	// Keep untrusted labels on one line and escape terminal control characters.
	quoted := strconv.QuoteToGraphic(value)
	return quoted[1 : len(quoted)-1]
}
