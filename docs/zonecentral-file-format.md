# ZoneCentral zone file format

Interoperability notes for reading a ZoneCentral folder or a volume rooted at an encrypted zone. `dezed --info` parses the public control metadata and can match a ZAF recipient. Local interoperability checks verified authenticated export, short-file decryption, and merged final chunks.

## Control file envelope

ZoneCentral keeps a hidden control file named `.zcctl` at the zone root. It associates the zone's encryption settings and access list with the files under that root. A nested zone can have its own settings and control file. [ZoneCentral security target, §§2.1.3–2.1.4](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf#page=10) · [SSTIC 2024, §3.6](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Article-zed-files__aux_frontires_du_rel-mougey.pdf#page=24)

The observed control file is 4,521 bytes. Offsets are zero-based and the end offset is exclusive.

| Start | End | Length | Observed encoding |
| ---: | ---: | ---: | --- |
| `0x0000` | `0x0100` | 256 | Product preamble ending in bytes `1a 00`. |
| `0x0100` | `0x0110` | 16 | Zone control format delimiter. |
| `0x0110` | `0x0112` | 2 | Wrapper version `0100`. |
| `0x0112` | `0x0122` | 16 | IV for the public metadata codec. |
| `0x0122` | `0x11a9` | 4,231 | Encoded control records. |

The control file has no CFB signature at offset zero. The published `.zed` `_ctlfile` delimiter and the repo's standalone `.zaf` delimiter are absent throughout the control file. The raw body at `0x0100` fails the `.zed` TLV length checks. The existing reader rejects the file both as a `.zed` archive and as a standalone `.zaf`. [Beucler's archive specification](https://blog.beuc.net/posts/dot-zed_archive_file_format/) · [Local ZAF interoperability notes](zaf-interoperability.md)

## Metadata records

The metadata includes the following fields. [Control-file field map](zcctl-zone-decryption-spec.md) · [ZoneCentral security target, §3.1.2.4](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf#page=20)

| Field | Documented meaning |
| --- | --- |
| Zone identifier, label, and absolute path | Identify and describe the zone. |
| Cipher settings and global IV | Configure decryption of files in the zone. |
| Exceptions | Identify files excluded from zone encryption. |
| Access records | Carry wrapped zone keys for authorized access entries. A personal access list has its own RSA key pair. The zone key is wrapped to the list's public key. |
| Integrity seal | The trailing record contains the wrapped seal key, the zone identifier, and an HMAC-SHA-256 tag. |

The control uses a four-byte big-endian tag, a four-byte big-endian value length, and the value bytes. Container values hold nested TLVs. Text fields use UTF-16LE. The reader bounds file size, record count, and nesting depth, and checks the seal structure and zone identifier. Inspection output identifies the report as unauthenticated. [Beucler's TLV specification](https://blog.beuc.net/posts/dot-zed_archive_file_format/#tlv-format)

## Authorized decryption

1. Read the control file and locate the access record for the public key in the explicitly supplied `.zaf`. `--source ZONE --info --redact --zaf Test.zaf` performs this check without prompting for a password. [Local ZAF interoperability notes](zaf-interoperability.md)
2. Unlock the `.zaf` with its password at a hidden local prompt. The observed recipient with wrapping ID `1` uses RSAES-PKCS1-v1_5. ZoneCentral's Q2021.1 certified configuration documents a PKCS#1 v2.2 RSA mode with SHA-256. [Local ZAF interoperability notes](zaf-interoperability.md) · [ZoneCentral security target, §2.3.2.1](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf#page=17)
3. Require the control seal before using the zone settings or creating output. The reader unwraps a 32-byte seal key with AES-CBC and PKCS#7 and checks HMAC-SHA-256 directly over the decoded control records preceding the seal. The seal must bind to the zone identifier. [ZoneCentral security target, FPT_SDI_EXT.2](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf#page=63)
4. Apply the authenticated cipher settings and exceptions:
   - Empty files (`0` bytes) remain empty.
   - Short files (`1..15` bytes) derive a per-filename stream mask from the uppercase basename encoded as UTF-16LE (without a NUL terminator): `mask = AES-ECB(zone_key, zone_iv XOR SHA-256(UTF-16LE(UPPER(basename)))[:16])`, and `plaintext = ciphertext XOR mask[:len]`. Renaming a `< 16`-byte encrypted file outside ZoneCentral changes its basename and therefore breaks decryption.
   - Files of at least `16` bytes are split into `512`-byte chunks, except when `512 < remaining < 528` (a trailing `1..15`-byte tail): ZoneCentral merges that tail into the preceding `512`-byte chunk so the final chunk is `513..527` bytes. Each chunk derives its IV as `AES-ECB(zone_key, zone_iv XOR LE64(chunk_index))` and decrypts with `CBC-CS3`. [Control-file layout notes](zcctl-zone-decryption-spec.md) · [NIST CBC ciphertext stealing addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final)

## Verification with ZoneCentral

Authenticated zone export matches the plaintext from corresponding `.zed` archives byte for byte. The 11 samples include `1`-, `8`-, and `15`-byte files with distinct basenames or subdirectories, `16`- and `17`-byte files, a `526`-byte merged-tail file (`512 + 14`), and a `3,648`-byte multi-chunk file. The CLI tests verify these exports on isolated copies and check ZAF-scoped session reuse.

The `.zaf` password can also be tested locally by extracting an archive with a matching recipient using `dezed --no-cache --zaf Test.zaf --output test-output Test.zed`. Archive and zone inspection use only the public identity. Zone extraction combines RSA unwrap and seal verification failures in a single authentication error.
