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
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

func zoneReferenceEncrypt(block cipher.Block, plain []byte, iv [16]byte) []byte {
	var encrypted []byte
	for position, index := 0, uint64(0); position < len(plain); position, index = position+512, index+1 {
		chunk := plain[position:min(len(plain), position+512)]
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
			continue
		}
		end := len(padded)
		encrypted = append(encrypted, padded[:end-32]...)
		encrypted = append(encrypted, padded[end-16:]...)
		encrypted = append(encrypted, padded[end-32:len(chunk)-16]...)
	}
	return encrypted
}

func TestZoneFileBoundaries(t *testing.T) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x93}, 32))
	iv := [16]byte{0x21, 0xef, 0x44, 0xab, 0x12, 0x64, 0x81, 0x55, 0xfe}
	for _, size := range []int{0, 16, 17, 31, 32, 33, 511, 512, 528, 529, 3648} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*37 + i/256)
		}
		ct := zoneReferenceEncrypt(block, plain, iv)
		if len(ct) != size {
			t.Fatalf("size %d, reference ciphertext length %d", size, len(ct))
		}
		var output bytes.Buffer
		if err := decryptZoneFile(&output, bytes.NewReader(ct), int64(size), block, iv); err != nil ||
			!bytes.Equal(output.Bytes(), plain) {
			t.Fatalf("size %d, incorrect plaintext or read error %v", size, err)
		}
	}
	for _, size := range []int{1, 15, 513, 527} {
		var output bytes.Buffer
		err := decryptZoneFile(&output, bytes.NewReader(make([]byte, size)), int64(size), block, iv)
		if !errors.Is(err, zed.ErrUnsupported) || output.Len() != 0 {
			t.Fatalf("size %d, unsupported short chunk returned %v after writing %d bytes", size, err, output.Len())
		}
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
	write("sub/encrypted.txt", zoneReferenceEncrypt(block, payload, control.iv))
	write("sub/Excluded.ZED", []byte("excluded"))
	write("empty.txt", nil)
	for _, destination := range []string{source, filepath.Join(source, "new"), base} {
		if status := exportZone(root, control, block, destination); status == 0 {
			t.Fatal("overlapping output was accepted")
		}
	}
	if _, err := root.Stat("new"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("overlapping destination was created")
	}
	destination := filepath.Join(base, "export")
	write("sub/.zcctl", encoded)
	if status := exportZone(root, control, block, destination); status == 0 {
		t.Fatal("nested zone was accepted")
	}
	if err := root.Remove("sub/.zcctl"); err != nil {
		t.Fatal(err)
	}
	write("short.txt", make([]byte, 15))
	if status := exportZone(root, control, block, destination); status == 0 {
		t.Fatal("encrypted short file was accepted")
	}
	if err := root.Remove("short.txt"); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("sub/encrypted.txt", "alias.txt"); err == nil {
		if status := exportZone(root, control, block, destination); status == 0 {
			t.Fatal("symlink was accepted")
		}
		if err := root.Remove("alias.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(destination); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("invalid source created a destination")
	}
	if status := exportZone(root, control, block, destination); status != 0 {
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
	if want := []string{"empty.txt", "sub/Excluded.ZED", "sub/encrypted.txt"}; !slices.Equal(names, want) {
		t.Fatalf("unexpected export manifest %s", strings.Join(names, ", "))
	}
	for file, want := range map[string][]byte{"empty.txt": nil, "sub/encrypted.txt": payload, "sub/Excluded.ZED": []byte("excluded")} {
		data, err := os.ReadFile(filepath.Join(destination, file))
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("%s export differs", file)
		}
	}
	if status := exportZone(root, control, block, destination); status == 0 {
		t.Fatal("export accepted a conflicting destination")
	}
}
