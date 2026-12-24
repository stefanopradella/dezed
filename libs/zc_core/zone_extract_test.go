package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/go-fde/zed"
)

func authenticatedZoneFixture(t *testing.T) (plain, key []byte, identity *rsa.PrivateKey) {
	t.Helper()
	identity, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key = bytes.Repeat([]byte{0x7b}, 32)
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, &identity.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	records, _ := zoneFixtureRecords()
	records[3] = zoneFixtureTLV(zoneAccessTag, zoneFixtureTLV(0x80630600,
		zoneFixtureTLV(0x00800500, x509.MarshalPKCS1PublicKey(&identity.PublicKey)),
		zoneFixtureTLV(0x80740500, wrapped), zoneFixtureNumber(0x807c0200, 1)))
	body := bytes.Join(records[:4], nil)
	sealKey := bytes.Repeat([]byte{0x3c}, 32)
	iv := bytes.Repeat([]byte{0xd5}, 16)
	block, _ := aes.NewCipher(key)
	paddedSealKey := append(bytes.Clone(sealKey), bytes.Repeat([]byte{16}, 16)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(paddedSealKey, paddedSealKey)
	mac := hmac.New(sha256.New, sealKey)
	mac.Write(body)
	records[4] = zoneFixtureTLV(zoneSealTag, zoneFixtureNumber(zoneVersionTag, 1),
		zoneFixtureTLV(0x80110600, zoneFixtureTLV(0x80200500, paddedSealKey), zoneFixtureNumber(0x80210200, 102),
			zoneFixtureTLV(0x80220500, iv), zoneFixtureTLV(0x80230300, make([]byte, 16)),
			zoneFixtureTLV(0x80240300, bytes.Repeat([]byte{0x41}, 16))),
		zoneFixtureTLV(0x80120600, zoneFixtureNumber(0x80300200, 3), zoneFixtureTLV(0x80310500, mac.Sum(nil))))
	return bytes.Join(records, nil), key, identity
}

func TestListZoneFilesSkipsUnreadableDirectory(t *testing.T) {
	source := t.TempDir()
	blocked := filepath.Join(source, "System Volume Information")
	if err := os.Mkdir(blocked, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(blocked, 0700); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.ReadDir(blocked); err == nil {
		t.Skip("filesystem allows reading the restricted directory")
	} else if !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "readable.txt"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := openZoneRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries, err := listZoneFiles(root, zoneControl{})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Path != "readable.txt" {
		t.Fatalf("unexpected zone entries: %v", entries)
	}
}

func TestZoneSealAuthentication(t *testing.T) {
	plain, _, identity := authenticatedZoneFixture(t)
	control, err := parseZoneControl(plain)
	if err != nil {
		t.Fatal(err)
	}
	if cipher, status := authenticateZone(control, identity); status != 0 || cipher == nil {
		t.Fatalf("valid fixture seal returned %d", status)
	}
	control.seal.tag = bytes.Clone(control.seal.tag)
	control.seal.tag[0] ^= 1
	cipher, badTag := authenticateZone(control, identity)
	if badTag == 0 || cipher != nil {
		t.Fatal("altered tag authenticated")
	}
	control.seal.tag[0] ^= 1
	control.seal.body = bytes.Clone(control.seal.body)
	control.seal.body[len(control.seal.body)-1] ^= 1
	if cipher, status := authenticateZone(control, identity); status != badTag || cipher != nil {
		t.Fatalf("altered control record returned %d, want %d", status, badTag)
	}
	control.seal.body[len(control.seal.body)-1] ^= 1
	control.recipients[0].wrappedKey = make([]byte, identity.Size())
	if cipher, status := authenticateZone(control, identity); status != badTag || cipher != nil {
		t.Fatalf("invalid RSA wrapping returned %d, want %d", status, badTag)
	}
}

func TestZoneCBCExactTwoBlocks(t *testing.T) {
	// SP 800-38A F.2.5 AES-256 CBC vectors, with the two ciphertext blocks
	// swapped as specified by the CBC-CS3 addendum.
	key, _ := hex.DecodeString("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	iv, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	ct, _ := hex.DecodeString("9cfc4e967edb808d679f777bc6702c7d" + "f58c4c04d6e5f1ba779eabfb5f7bfbd6")
	want, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51")
	block, _ := aes.NewCipher(key)
	decryptZoneChunk(block, iv, ct)
	if !bytes.Equal(ct, want) {
		t.Fatal("CBC-CS3 did not restore the NIST reference plaintext")
	}
}

func zoneReferenceEncrypt(block cipher.Block, name string, plain []byte, iv [16]byte) []byte {
	if len(plain) == 0 {
		return nil
	}
	if len(plain) < 16 {
		units := utf16.Encode([]rune(strings.ToUpper(name)))
		var encoded []byte
		for _, u := range units {
			encoded = binary.LittleEndian.AppendUint16(encoded, u)
		}
		digest := sha256.Sum256(encoded)
		var mask [16]byte
		for i := range mask {
			mask[i] = iv[i] ^ digest[i]
		}
		block.Encrypt(mask[:], mask[:])
		out := make([]byte, len(plain))
		for i := range plain {
			out[i] = plain[i] ^ mask[i]
		}
		return out
	}
	var encrypted []byte
	for position, index := 0, uint64(0); position < len(plain); index++ {
		remaining := len(plain) - position
		chunkSize := 512
		if remaining < 512+16 {
			chunkSize = remaining
		}
		chunk := plain[position : position+chunkSize]
		counter := iv
		for byteIndex := 0; byteIndex < 8; byteIndex++ {
			counter[byteIndex] ^= byte(index >> (8 * byteIndex))
		}
		block.Encrypt(counter[:], counter[:])
		padded := make([]byte, (len(chunk)+15)/16*16)
		copy(padded, chunk)
		cipher.NewCBCEncrypter(block, counter[:]).CryptBlocks(padded, padded)
		if len(padded) == 16 {
			encrypted = append(encrypted, padded...)
		} else {
			end := len(padded)
			encrypted = append(encrypted, padded[:end-32]...)
			encrypted = append(encrypted, padded[end-16:]...)
			encrypted = append(encrypted, padded[end-32:len(chunk)-16]...)
		}
		position += chunkSize
	}
	return encrypted
}

func TestZoneFileBoundaries(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x93}, 32))
	iv := [16]byte{0x21, 0xef, 0x44, 0xab, 0x12, 0x64, 0x81, 0x55, 0xfe}
	for _, size := range []int{0, 1, 8, 15, 16, 17, 31, 32, 33, 511, 512, 513, 526, 527, 528, 529, 1024, 1025, 1038, 1039, 1040, 3648} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*37 + i/256)
		}
		name := "Sample.txt"
		ct := zoneReferenceEncrypt(block, name, plain, iv)
		if len(ct) != size {
			t.Fatalf("size %d, reference ciphertext length %d", size, len(ct))
		}
		var output bytes.Buffer
		if err := decryptZoneFile(&output, bytes.NewReader(ct), name, int64(size), block, iv); err != nil ||
			!bytes.Equal(output.Bytes(), plain) {
			t.Fatalf("size %d, incorrect plaintext or read error %v", size, err)
		}
	}
	// Short files derive their mask from the uppercase basename (case-insensitive).
	shortPlain := []byte("0123456789abcde")
	ctLower := zoneReferenceEncrypt(block, "short.txt", shortPlain, iv)
	ctUpper := zoneReferenceEncrypt(block, "SHORT.TXT", shortPlain, iv)
	ctOther := zoneReferenceEncrypt(block, "other.txt", shortPlain, iv)
	if !bytes.Equal(ctLower, ctUpper) {
		t.Fatal("short-file encryption was case-sensitive")
	}
	if bytes.Equal(ctLower, ctOther) {
		t.Fatal("different basenames produced identical short-file ciphertexts")
	}
	var out bytes.Buffer
	if err := decryptZoneFile(&out, bytes.NewReader(ctLower), "SHORT.TXT", int64(len(shortPlain)), block, iv); err != nil ||
		!bytes.Equal(out.Bytes(), shortPlain) {
		t.Fatalf("case-insensitive short-file decrypt failed: %v", err)
	}
	if err := decryptZoneFile(&bytes.Buffer{}, bytes.NewReader(ctLower), "", int64(len(shortPlain)), block, iv); !errors.Is(err, zed.ErrFormat) {
		t.Fatalf("empty short-file name returned %v, want ErrFormat", err)
	}
}

func TestZoneExceptionPatterns(t *testing.T) {
	rules := []zoneException{{"ROOT?.INI", false}, {"*.ZED", true}, {"CACHE*/ITEM[1].?", true}}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"rootλ.ini", true}, {"sub/rootλ.ini", false}, {"sub/file.ZeD", true}, {"sub/file.zed.txt", false},
		{"cacheA/item[1].q", true}, {"cacheA/item1.q", false}, {"cacheA/sub/item[1].q", false},
	} {
		if got := zoneExcluded(rules, tc.name); got != tc.want {
			t.Errorf("%q got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestZoneExport(t *testing.T) {
	plain, _, identity := authenticatedZoneFixture(t)
	base := t.TempDir()
	source := filepath.Join(base, "source")
	if err := os.MkdirAll(filepath.Join(source, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	encoded := zoneFixtureEnvelope(plain)
	write := func(name string, data []byte) {
		t.Helper()
		if err := root.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(zoneControlName, encoded)
	write("Zone.sav", encoded)
	control, err := readZoneControlAt(root)
	if err != nil {
		t.Fatal(err)
	}
	block, status := authenticateZone(control, identity)
	if status != 0 {
		t.Fatalf("candidate seal authentication returned %d", status)
	}
	payload := bytes.Repeat([]byte("zone payload\n"), 41)
	shortPayload := []byte("short zone data")
	mergedPayload := bytes.Repeat([]byte("A"), 526)
	write("sub/encrypted.txt", zoneReferenceEncrypt(block, "encrypted.txt", payload, control.iv))
	write("sub/short.txt", zoneReferenceEncrypt(block, "short.txt", shortPayload, control.iv))
	write("sub/merged.txt", zoneReferenceEncrypt(block, "merged.txt", mergedPayload, control.iv))
	write("sub/Excluded.ZED", []byte("excluded"))
	write("empty.txt", nil)
	for _, destination := range []string{source, filepath.Join(source, "new"), base} {
		if status := exportZone(root, control, block, destination, true); status == 0 {
			t.Fatal("overlapping output was accepted")
		}
	}
	if _, err := root.Stat("new"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("overlapping destination was created")
	}
	destination := filepath.Join(base, "export")
	write("sub/.zcctl", encoded)
	if status := exportZone(root, control, block, destination, false); status == 0 {
		t.Fatal("nested zone was accepted")
	}
	if err := root.Remove("sub/.zcctl"); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("sub/encrypted.txt", "alias.txt"); err == nil {
		if status := exportZone(root, control, block, destination, false); status == 0 {
			t.Fatal("symlink was accepted")
		}
		if err := root.Remove("alias.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(destination); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("invalid source created a destination")
	}
	if status := exportZone(root, control, block, destination, false); status != 0 {
		t.Fatalf("zone export returned %d", status)
	}
	var names []string
	if err := fs.WalkDir(os.DirFS(destination), ".", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			names = append(names, name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wantFiles := map[string][]byte{
		"empty.txt":         nil,
		"sub/Excluded.ZED":  []byte("excluded"),
		"sub/encrypted.txt": payload,
		"sub/merged.txt":    mergedPayload,
		"sub/short.txt":     shortPayload,
	}
	if want := []string{"empty.txt", "sub/Excluded.ZED", "sub/encrypted.txt", "sub/merged.txt", "sub/short.txt"}; !slices.Equal(names, want) {
		t.Fatalf("unexpected export manifest %s", strings.Join(names, ", "))
	}
	for file, want := range wantFiles {
		data, err := os.ReadFile(filepath.Join(destination, file))
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("%s export differs", file)
		}
	}
	if status := exportZone(root, control, block, destination, false); status == 0 {
		t.Fatal("export accepted a conflicting destination")
	}
	replaced := filepath.Join(destination, "sub", "encrypted.txt")
	if err := os.WriteFile(replaced, []byte("old output"), 0600); err != nil {
		t.Fatal(err)
	}
	if status := exportZone(root, control, block, destination, true); status != 0 {
		t.Fatalf("zone export with overwrite returned %d", status)
	}
	if data, err := os.ReadFile(replaced); err != nil || !bytes.Equal(data, payload) {
		t.Fatal("zone export did not replace the existing file")
	}

	existingEmpty := filepath.Join(base, "existing-empty")
	if err := os.Mkdir(existingEmpty, 0700); err != nil {
		t.Fatal(err)
	}
	if status := exportZone(root, control, block, existingEmpty, false); status != 0 {
		t.Fatalf("export into existing empty directory returned %d", status)
	}
	for file, want := range wantFiles {
		data, err := os.ReadFile(filepath.Join(existingEmpty, file))
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("existing empty destination %s differs", file)
		}
	}

	t.Chdir(base)
	if status := exportZone(root, control, block, "relative-export", false); status != 0 {
		t.Fatalf("export to relative destination returned %d", status)
	}
	if data, err := os.ReadFile(filepath.Join(base, "relative-export", "sub", "encrypted.txt")); err != nil || !bytes.Equal(data, payload) {
		t.Fatal("relative destination export differs")
	}

	aliasBase := t.TempDir()
	linkedSource := filepath.Join(aliasBase, "zone-link")
	if err := os.Symlink(source, linkedSource); err == nil {
		linkedRoot, err := openZoneRoot(linkedSource)
		if err != nil {
			t.Fatalf("openZoneRoot rejected symlinked zone root: %v", err)
		}
		defer linkedRoot.Close()
		for _, blocked := range []string{source, filepath.Join(source, "new"), base, linkedSource} {
			if status := exportZone(linkedRoot, control, block, blocked, false); status == 0 {
				t.Fatalf("symlinked zone root accepted overlapping destination %q", blocked)
			}
		}
		linkedOut := filepath.Join(aliasBase, "linked-export")
		if status := exportZone(linkedRoot, control, block, linkedOut, false); status != 0 {
			t.Fatalf("export from symlinked zone root returned %d", status)
		}
		if data, err := os.ReadFile(filepath.Join(linkedOut, "sub", "encrypted.txt")); err != nil || !bytes.Equal(data, payload) {
			t.Fatal("symlinked zone root export differs")
		}
	}
}
