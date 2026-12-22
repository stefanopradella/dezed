package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/go-fde/zed"
)

func zoneFixtureTLV(tag uint32, fields ...[]byte) []byte {
	record := make([]byte, 8)
	for _, field := range fields {
		record = append(record, field...)
	}
	binary.BigEndian.PutUint32(record, tag)
	binary.BigEndian.PutUint32(record[4:], uint32(len(record)-8))
	return record
}

func zoneFixtureNumber(tag, n uint32) []byte {
	return zoneFixtureTLV(tag, binary.BigEndian.AppendUint32(nil, n))
}

func zoneFixtureText(tag uint32, text string) []byte {
	var value []byte
	for _, unit := range utf16.Encode([]rune(text + "\x00")) {
		value = binary.LittleEndian.AppendUint16(value, unit)
	}
	return zoneFixtureTLV(tag, value)
}

func zoneFixtureRecords() ([][]byte, *rsa.PublicKey) {
	// Deterministic public-key encoding for parser tests. No private key is used.
	public := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(673), 2047, 1), E: 65537}
	zoneID := bytes.Repeat([]byte{0x41}, 16)
	return [][]byte{
		zoneFixtureNumber(zoneVersionTag, 1),
		zoneFixtureTLV(zonePropertiesTag,
			zoneFixtureTLV(0x80210100, []byte{1}), zoneFixtureTLV(0x80220300, make([]byte, 16)),
			zoneFixtureText(0x00230400, "zone λ\nlabel"), zoneFixtureText(0x00240400, `C:\`),
			zoneFixtureTLV(0x80250300, zoneID), zoneFixtureNumber(0x80270200, 107),
			zoneFixtureNumber(0x80260200, 32), zoneFixtureTLV(0x80280500, make([]byte, 16)),
			zoneFixtureText(0x00310400, `C:\fixture`)),
		zoneFixtureTLV(zoneExceptionsTag, zoneFixtureTLV(0x80510600,
			zoneFixtureText(0x80530400, "*.zed"), zoneFixtureTLV(0x80540100, []byte{1}),
			zoneFixtureNumber(0x00570200, 0x11))),
		zoneFixtureTLV(zoneAccessTag, zoneFixtureTLV(0x80630600,
			zoneFixtureText(0x80710400, "synthetic recipient"), zoneFixtureText(0x807f0400, "synthetic.zaf"),
			zoneFixtureTLV(0x00800500, x509.MarshalPKCS1PublicKey(public)),
			zoneFixtureTLV(0x80740500, make([]byte, public.Size())), zoneFixtureNumber(0x807c0200, 1))),
		zoneFixtureTLV(zoneSealTag, zoneFixtureNumber(zoneVersionTag, 1),
			zoneFixtureTLV(0x80110600, zoneFixtureTLV(0x80200500, make([]byte, 48)), zoneFixtureNumber(0x80210200, 102),
				zoneFixtureTLV(0x80220500, make([]byte, 16)), zoneFixtureTLV(0x80230300, make([]byte, 16)),
				zoneFixtureTLV(0x80240300, zoneID)),
			zoneFixtureTLV(0x80120600, zoneFixtureNumber(0x80300200, 3), zoneFixtureTLV(0x80310500, make([]byte, 32)))),
	}, public
}

func zoneFixtureEnvelope(plain []byte) []byte {
	data := make([]byte, zoneHeaderBytes+len(plain))
	data[zoneBannerBytes-2], data[zoneIVOffset-2] = 0x1a, 1
	copy(data[zoneBannerBytes:], zoneDelimiter)
	iv := data[zoneIVOffset:zoneHeaderBytes]
	copy(iv, "Test metadata IV")
	block, _ := aes.NewCipher([]byte(zoneCodecKey))
	ct := data[zoneHeaderBytes:]
	full := len(plain) / aes.BlockSize * aes.BlockSize
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct[:full], plain[:full])
	if full != len(plain) {
		if full != 0 {
			iv = ct[full-aes.BlockSize : full]
		}
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(ct[full:], plain[full:])
	}
	return data
}

func TestZoneControlPreflight(t *testing.T) {
	records, public := zoneFixtureRecords()
	plain := bytes.Join(records, nil)
	control, err := decodeZoneControl(zoneFixtureEnvelope(plain))
	if err != nil {
		t.Fatal(err)
	}
	if err := control.matchZAF(public); err != nil {
		t.Fatal("matching public key rejected")
	}
	if err := control.matchZAF(&rsa.PublicKey{N: public.N, E: 3}); !errors.Is(err, zed.ErrNoAccess) {
		t.Fatal("different public key was not rejected")
	}
	if text := formatZoneInfo(control, true); strings.Contains(text, "fixture") || strings.Contains(text, "synthetic") ||
		strings.Contains(text, "zone λ") || !strings.Contains(text, "[redacted] (ZAF reference)") {
		t.Fatal("redacted zone information exposed identifying fields")
	}
	if text := formatZoneInfo(control, false); !strings.Contains(text, `zone λ\nlabel`) ||
		!strings.Contains(text, "synthetic.zaf (ZAF reference)") {
		t.Fatal("zone information did not display escaped text and ZAF filename")
	}
}

func TestZoneControlRejectsInvalidMetadata(t *testing.T) {
	records, _ := zoneFixtureRecords()
	plain := bytes.Join(records, nil)
	const (
		properties = 1
		seal       = 4
	)
	differentZone := bytes.ReplaceAll(records[seal], bytes.Repeat([]byte{0x41}, 16), bytes.Repeat([]byte{0x42}, 16))
	wrongMode := bytes.Replace(records[properties], zoneFixtureNumber(0x80270200, 107), zoneFixtureNumber(0x80270200, 104), 1)
	wrongWidth := bytes.Replace(records[properties], zoneFixtureNumber(0x80260200, 32), zoneFixtureTLV(0x80260200, []byte{32}), 1)
	binary.BigEndian.PutUint32(wrongWidth[4:], uint32(len(wrongWidth)-8))
	wideRecord := []byte{0, 0, 5, 0, 0xff, 0xff, 0xff, 0xff}
	deepRecords := zoneFixtureNumber(zoneVersionTag, 1)
	for i := 0; i < maxZoneTLVDepth; i++ {
		deepRecords = zoneFixtureTLV(zonePropertiesTag, deepRecords)
	}
	for _, test := range []struct {
		name  string
		plain []byte
		want  error
	}{
		{"empty", nil, zed.ErrFormat},
		{"truncated header", plain[:7], zed.ErrFormat},
		{"truncated value", plain[:len(plain)-1], zed.ErrFormat},
		{"record length out of bounds", wideRecord, zed.ErrFormat},
		{"nesting limit", deepRecords, zed.ErrFormat},
		{"record count limit", bytes.Repeat(zoneFixtureTLV(0x00010500), maxZoneTLVs+1), zed.ErrFormat},
		{"duplicate version", append(bytes.Clone(plain), records[0]...), zed.ErrFormat},
		{"missing seal", bytes.Join(records[:seal], nil), zed.ErrFormat},
		{"foreign seal", bytes.Join(append(records[:seal:seal], differentZone), nil), zed.ErrFormat},
		{"wrong property width", bytes.Replace(plain, records[properties], wrongWidth, 1), zed.ErrFormat},
		{"unsupported mode", bytes.Replace(plain, records[properties], wrongMode, 1), zed.ErrUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseZoneControl(test.plain); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
	badDelimiter := zoneFixtureEnvelope(plain)
	badDelimiter[zoneBannerBytes] ^= 1
	if _, err := decodeZoneControl(badDelimiter); !errors.Is(err, zed.ErrFormat) {
		t.Fatalf("invalid envelope delimiter returned %v", err)
	}
	badVersion := zoneFixtureEnvelope(plain)
	badVersion[zoneIVOffset-2] = 2
	if _, err := decodeZoneControl(badVersion); !errors.Is(err, zed.ErrUnsupported) {
		t.Fatalf("unsupported wrapper version returned %v", err)
	}
}

func TestZoneControlRootedRead(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, zoneControlName)
	if _, err := readZoneControl(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing control file returned %v", err)
	}
	if err := os.WriteFile(name, make([]byte, maxZoneCtlBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readZoneControl(dir); !errors.Is(err, zed.ErrFormat) {
		t.Fatalf("oversized control file returned %v", err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	records, _ := zoneFixtureRecords()
	if err := os.WriteFile(filepath.Join(dir, "control"), zoneFixtureEnvelope(bytes.Join(records, nil)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("control", name); err != nil {
		t.Skip("symlinks unavailable on this system")
	}
	if _, err := readZoneControl(dir); !errors.Is(err, zed.ErrFormat) {
		t.Fatalf("symlink control file returned %v", err)
	}
}
