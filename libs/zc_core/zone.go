package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/go-fde/zed"
)

const (
	zoneControlName = ".zcctl"
	zoneDelimiter   = "\x06\x32\x60\x70\x92\x06\x64\x91\x19\x29\x06\x73\x52\x46\x51\x00"
	zoneBannerBytes = 256
	zoneIVOffset    = zoneBannerBytes + len(zoneDelimiter) + 2
	zoneHeaderBytes = zoneIVOffset + aes.BlockSize
	maxZoneCtlBytes = 1 << 20
	maxZoneTLVs     = 4096
	maxZoneTLVDepth = 8
	maxZoneUsers    = 64
	zoneKeyBytes    = 32

	zoneVersionTag    = 0x80100200
	zonePropertiesTag = 0x80110600
	zoneExceptionsTag = 0x80130600
	zoneAccessTag     = 0x80140600
	zoneSealTag       = 0x001b0600
)

// Published metadata codec constant shared with the Zed control-file format.
// See docs/zcctl-zone-decryption-spec.md and Beucler's Zed format specification.
const zoneCodecKey = "\x37\xf1\x3c\xf8\x1c\x78\x0a\xf2\x6b\x6a\x52\x65\x4f\x79\x4a\xef"

type zoneControl struct {
	label, drive, path string
	recipients         []zoneRecipient
	exceptions         []zoneException
	iv                 [aes.BlockSize]byte
	seal               zoneSeal
	encodedDigest      [sha256.Size]byte
	encodedSize        int64
}

type zoneRecipient struct {
	zed.User
	wrapMode   uint32
	wrappedKey []byte
}

type zoneException struct {
	pattern   string
	recursive bool
}

type zoneSeal struct {
	wrappedKey, iv, tag, body []byte
}

type zoneTLV struct {
	tag      uint32
	offset   int // header offset in the decoded payload
	value    []byte
	children []zoneTLV
}

func isZoneSource(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func readZoneControl(path string) (zoneControl, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return zoneControl{}, err
	}
	defer root.Close()
	return readZoneControlAt(root)
}

func readZoneControlAt(root *os.Root) (zoneControl, error) {
	file, opened, err := openZoneFile(root, zoneControlName)
	if err != nil {
		return zoneControl{}, err
	}
	defer file.Close()
	if opened.Size() > maxZoneCtlBytes {
		return zoneControl{}, zed.ErrFormat
	}
	data, err := io.ReadAll(io.LimitReader(file, maxZoneCtlBytes+1))
	if err != nil {
		return zoneControl{}, err
	}
	return decodeZoneControl(data)
}

// decodeZoneControl decodes the public metadata in place. Verify the seal
// before using the result to process files.
func decodeZoneControl(data []byte) (zoneControl, error) {
	if len(data) < zoneHeaderBytes+8 || len(data) > maxZoneCtlBytes ||
		!bytes.Equal(data[zoneBannerBytes-2:zoneBannerBytes], []byte{0x1a, 0}) ||
		!bytes.Equal(data[zoneBannerBytes:zoneIVOffset-2], []byte(zoneDelimiter)) {
		return zoneControl{}, zed.ErrFormat
	}
	if data[zoneIVOffset-2] != 1 || data[zoneIVOffset-1] != 0 {
		return zoneControl{}, zed.ErrUnsupported
	}
	digest := sha256.Sum256(data)
	iv, payload := data[zoneIVOffset:zoneHeaderBytes], data[zoneHeaderBytes:]
	block, _ := aes.NewCipher([]byte(zoneCodecKey))
	full := len(payload) / aes.BlockSize * aes.BlockSize
	if full < len(payload) {
		previous := iv
		if full != 0 {
			previous = payload[full-aes.BlockSize : full]
		}
		var mask [aes.BlockSize]byte
		block.Encrypt(mask[:], previous)
		subtle.XORBytes(payload[full:], payload[full:], mask[:])
	}
	if full != 0 {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(payload[:full], payload[:full])
	}
	control, err := parseZoneControl(payload)
	control.encodedDigest = digest
	control.encodedSize = int64(len(data))
	return control, err
}

func parseZoneTLVs(data []byte, offset, depth int, remaining *int) ([]zoneTLV, error) {
	const headerSize = 8
	var records []zoneTLV
	for len(data) != 0 {
		if len(data) < headerSize || *remaining == 0 || depth > maxZoneTLVDepth {
			return nil, zed.ErrFormat
		}
		tag, size := binary.BigEndian.Uint32(data), binary.BigEndian.Uint32(data[4:])
		if size > uint32(len(data)-headerSize) {
			return nil, zed.ErrFormat
		}
		end := headerSize + int(size)
		record := zoneTLV{tag: tag, offset: offset, value: data[headerSize:end]}
		*remaining -= 1
		kind := tag >> 8 & 0xff
		switch kind {
		case 1, 2, 3:
			width := [...]uint32{1, 4, 16}[kind-1]
			if size != width {
				return nil, zed.ErrFormat
			}
		case 4:
			if size%2 != 0 {
				return nil, zed.ErrFormat
			}
		case 6:
			var err error
			record.children, err = parseZoneTLVs(record.value, offset+headerSize, depth+1, remaining)
			if err != nil {
				return nil, err
			}
		}
		records = append(records, record)
		data, offset = data[end:], offset+end
	}
	return records, nil
}

// These scopes contain singletons. List containers are processed directly.
func zoneFields(records []zoneTLV, required ...uint32) (map[uint32]zoneTLV, error) {
	fields := make(map[uint32]zoneTLV, len(records))
	for _, record := range records {
		if _, exists := fields[record.tag]; exists {
			return nil, zed.ErrFormat
		}
		fields[record.tag] = record
	}
	for _, tag := range required {
		if _, exists := fields[tag]; !exists {
			return nil, zed.ErrFormat
		}
	}
	return fields, nil
}

func parseZoneControl(payload []byte) (zoneControl, error) {
	remaining := maxZoneTLVs
	records, err := parseZoneTLVs(payload, 0, 1, &remaining)
	if err != nil {
		return zoneControl{}, err
	}
	top, err := zoneFields(records, zoneVersionTag, zonePropertiesTag, zoneExceptionsTag, zoneAccessTag, zoneSealTag)
	if err != nil {
		return zoneControl{}, err
	}
	if binary.BigEndian.Uint32(top[zoneVersionTag].value) != 1 {
		return zoneControl{}, zed.ErrUnsupported
	}
	const (
		encryptedTag = 0x80210100
		zoneIDTag    = 0x80250300
		modeTag      = 0x80270200
		keyLengthTag = 0x80260200
		zoneIVTag    = 0x80280500
	)
	props, err := zoneFields(top[zonePropertiesTag].children, encryptedTag, 0x80220300, zoneIDTag, modeTag, keyLengthTag, zoneIVTag)
	if err != nil || len(props[zoneIVTag].value) != aes.BlockSize {
		return zoneControl{}, zed.ErrFormat
	}
	if props[encryptedTag].value[0] != 1 || binary.BigEndian.Uint32(props[modeTag].value) != 107 ||
		binary.BigEndian.Uint32(props[keyLengthTag].value) != zoneKeyBytes {
		return zoneControl{}, zed.ErrUnsupported
	}
	if records[len(records)-1].tag != zoneSealTag {
		return zoneControl{}, zed.ErrFormat
	}
	seal, err := parseZoneSeal(top[zoneSealTag], props[zoneIDTag].value, payload)
	if err != nil {
		return zoneControl{}, err
	}
	rules := top[zoneExceptionsTag].children
	exceptions := make([]zoneException, 0, len(rules))
	for _, rule := range rules {
		fields, err := zoneFields(rule.children, 0x80530400, 0x00570200)
		if rule.tag != 0x80510600 || err != nil || len(fields[0x80530400].value) == 0 {
			return zoneControl{}, zed.ErrFormat
		}
		recursive := fields[0x80540100].value
		if len(recursive) != 0 && recursive[0] > 1 {
			return zoneControl{}, zed.ErrFormat
		}
		switch binary.BigEndian.Uint32(fields[0x00570200].value) {
		case 0x01, 0x0a, 0x11:
		default:
			return zoneControl{}, zed.ErrUnsupported
		}
		pattern := strings.ToUpper(strings.ReplaceAll(zoneText(fields[0x80530400].value), `\`, "/"))
		if pattern == "" || strings.ContainsRune(pattern, 0) {
			return zoneControl{}, zed.ErrFormat
		}
		exceptions = append(exceptions, zoneException{pattern, len(recursive) != 0 && recursive[0] == 1})
	}
	recipients, err := parseZoneRecipients(top[zoneAccessTag].children)
	if err != nil {
		return zoneControl{}, err
	}
	return zoneControl{
		label: zoneText(props[0x00230400].value), drive: zoneText(props[0x00240400].value),
		path: zoneText(props[0x00310400].value), recipients: recipients, exceptions: exceptions,
		iv: [aes.BlockSize]byte(props[zoneIVTag].value), seal: seal,
	}, nil
}

// The seal must be present and structurally bound to the zone. This check does
// not authenticate the metadata or grant access to any file.
func parseZoneSeal(record zoneTLV, zoneID, payload []byte) (zoneSeal, error) {
	const wrapTag, macTag = 0x80110600, 0x80120600
	fields, err := zoneFields(record.children, zoneVersionTag, wrapTag, macTag)
	if err != nil {
		return zoneSeal{}, err
	}
	if binary.BigEndian.Uint32(fields[zoneVersionTag].value) != 1 {
		return zoneSeal{}, zed.ErrUnsupported
	}
	const wrappedKeyTag, wrapModeTag, wrapIVTag = 0x80200500, 0x80210200, 0x80220500
	const sealIDTag, boundZoneTag = 0x80230300, 0x80240300
	wrap, err := zoneFields(fields[wrapTag].children, wrappedKeyTag, wrapModeTag, wrapIVTag, sealIDTag, boundZoneTag)
	if err != nil || len(wrap[wrappedKeyTag].value) != 3*aes.BlockSize || len(wrap[wrapIVTag].value) != aes.BlockSize ||
		!bytes.Equal(wrap[boundZoneTag].value, zoneID) {
		return zoneSeal{}, zed.ErrFormat
	}
	const digestIDTag, digestTag = 0x80300200, 0x80310500
	mac, err := zoneFields(fields[macTag].children, digestIDTag, digestTag)
	if err != nil || len(mac[digestTag].value) != sha256.Size || mac[digestTag].offset+8+sha256.Size != len(payload) {
		return zoneSeal{}, zed.ErrFormat
	}
	if binary.BigEndian.Uint32(wrap[wrapModeTag].value) != 102 || binary.BigEndian.Uint32(mac[digestIDTag].value) != 3 {
		return zoneSeal{}, zed.ErrUnsupported
	}
	return zoneSeal{wrap[wrappedKeyTag].value, wrap[wrapIVTag].value, mac[digestTag].value, payload[:record.offset]}, nil
}

func parseZoneRecipients(records []zoneTLV) ([]zoneRecipient, error) {
	if len(records) == 0 || len(records) > maxZoneUsers {
		return nil, zed.ErrFormat
	}
	users := make([]zoneRecipient, 0, len(records))
	for _, record := range records {
		fields, err := zoneFields(record.children)
		if err != nil {
			return nil, err
		}
		user := zoneRecipient{User: zed.User{Login: zoneText(fields[0x80710400].value)}}
		switch record.tag {
		case 0x80610600:
			user.Method = "password"
		case 0x80620600:
			user.Method = "rsa"
		case 0x80630600:
			user.Method = "zaf"
			user.KeyFile = zoneText(fields[0x807f0400].value)
			const publicKeyTag, wrappedKeyTag, wrapModeTag = 0x00800500, 0x80740500, 0x807c0200
			der := fields[publicKeyTag].value
			if len(der) == 0 || len(der) > 2048 || len(fields[wrapModeTag].value) == 0 {
				return nil, zed.ErrFormat
			}
			public, err := x509.ParsePKCS1PublicKey(der)
			if err != nil || public.N.BitLen() < 2048 || public.N.BitLen() > 8192 ||
				public.E < 3 || public.E > 1<<31-1 || public.E%2 == 0 || len(fields[wrappedKeyTag].value) != public.Size() {
				return nil, zed.ErrFormat
			}
			user.PublicKey = public
			user.wrapMode = binary.BigEndian.Uint32(fields[wrapModeTag].value)
			user.wrappedKey = fields[wrappedKeyTag].value
		default:
			return nil, zed.ErrUnsupported
		}
		users = append(users, user)
	}
	return users, nil
}

func (control zoneControl) matchZAF(public *rsa.PublicKey) error {
	_, err := control.zafRecipient(public)
	return err
}

func (control zoneControl) zafRecipient(public *rsa.PublicKey) (*zoneRecipient, error) {
	var match *zoneRecipient
	for i := range control.recipients {
		user := &control.recipients[i]
		if user.PublicKey != nil && public.Equal(user.PublicKey) {
			if match != nil {
				return nil, zed.ErrFormat
			}
			match = user
		}
	}
	if match == nil {
		return nil, zed.ErrNoAccess
	}
	if match.wrapMode != 1 {
		return nil, zed.ErrUnsupported
	}
	return match, nil
}

func zoneText(value []byte) string {
	units := make([]uint16, len(value)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(value[i*2:])
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\x00")
}

func formatZoneInfo(control zoneControl, redact bool) string {
	label, drive, path := "[redacted]", "[redacted]", "[redacted]"
	if !redact {
		label, drive, path = displayText(control.label), displayText(control.drive), displayText(control.path)
	}
	var report strings.Builder
	report.WriteString("ZoneCentral control metadata (unauthenticated)\nEncryption: AES-CBC-CTS-3 - 256 bits\nFormat: 0100, structure 1\n")
	fmt.Fprintf(&report, "Label: %s\nDrive: %s\nPath: %s\n\n", label, drive, path)
	report.WriteString("Accesses to this zone\n")
	for _, recipient := range control.recipients {
		writeAccessRows(&report, []zed.User{recipient.User}, redact)
	}
	return report.String()
}
