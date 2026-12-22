# ZoneCentral `.zcctl` & Zone Decryption Specification

Clean-room format findings and implementation blueprint for decrypting a ZoneCentral encrypted folder (zone) in `dezed`, derived from redacted structural analysis of a zone control file, an encrypted payload, and a matching standalone `.zaf` v0100 identity file, as well as public documentation ([SSTIC 2024, §3.6](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Article-zed-files__aux_frontires_du_rel-mougey.pdf#page=24), [SSTIC 2024 slides 62–65](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Slides-zed-files__aux_frontires_du_rel-mougey.pdf#page=61), [ANSSI ZoneCentral Q2021.1 Security Target](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf), [NIST SP 800-38A Addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final)).

No personal identifiers, paths, passwords, salts, IVs, public-key moduli, or ciphertexts are included in this document.

---

## 1. `.zcctl` Outer Envelope (Verified)

ZoneCentral stores a hidden control file named `.zcctl` at the root of an encrypted zone (observed size of `4,521` bytes). Its outer envelope uses the exact same 290-byte structure and static 128-bit `AES-128-CBC-STREAM` obfuscation key as a standalone `.zaf` file, differing only in the preamble wording and the 16-byte format delimiter:

| Start | End | Length | Field | Observed Value / Semantics |
| ---: | ---: | ---: | :--- | :--- |
| `0x0000` | `0x00FE` | `254 B` | Warning banner | ASCII notice: `CAUTION! THIS FILE BELONGS TO ZONECENTRAL.\r\nPLEASE DO NOT EDIT NOR MODIFY. \r\nAny corruption in this file may render other files unreadable\r\nand lead to data loss.` padded with `0x20` spaces to `0x00FE` (no NUL after `loss.`). |
| `0x00FE` | `0x0100` | `2 B` | Banner terminator | `1A 00` (DOS `^Z` + NUL; total preamble = `256 B`). |
| `0x0100` | `0x0110` | `16 B` | `ZCCTL_DELIM` | `06 32 60 70 92 06 64 91 19 29 06 73 52 46 51 00` |
| `0x0110` | `0x0112` | `2 B` | `wrapper_ver` | `01 00` (`"0100"`) |
| `0x0112` | `0x0122` | `16 B` | `obf_iv` | 16-byte IV for outer de-obfuscation |
| `0x0122` | `EOF` | `N - 290` | `obf_payload` | Continuous `AES-128-CBC-STREAM` (`AES-CBC-ZED`) ciphertext (`4,231 B` observed, `4231 mod 16 = 7`, runs straight to EOF with no trailing length or trailer). |

* **Static obfuscation key (`128-bit`):** `37 F1 3C F8 1C 78 0A F2 6B 6A 52 65 4F 79 4A EF` (shared across `.zed` `_ctlfile`, `.zaf`, and `.zcctl`).
* **Delimiter relationship across PRIM'X formats:**
  * `.zed` `_ctlfile` (`ZED_DELIM`): `07 65 92 1A 2A | 07 74 53 47 52 | 07 33 61 71 93 | 00`
  * `.zaf` (`ZAF_DELIM`):            `07 33 61 71 93 | 07 65 92 1A 2A | 07 74 53 47 52 | 00` (5-byte chunk right-rotation of `ZED_DELIM`)
  * `.zcctl` (`ZCCTL_DELIM`):        `06 32 60 70 92 | 06 64 91 19 29 | 06 73 52 46 51 | 00` (each nonzero byte of `ZAF_DELIM` minus `1`)

---

## 2. De-obfuscated `.zcctl` TLV Schema

De-obfuscating `data[290:]` yields `4,231` bytes of recursive big-endian TLV records (`4 B tag || 4 B uint32be length || value`, exact EOF with zero trailing bytes). As in `.zed` and `.zaf`, `(tag >> 8) & 0xFF` encodes the value type (`0x01` `u8`, `0x02` `u32be`, `0x03` `16 B` ID/digest, `0x04` `UTF-16LE` string, `0x05` binary/FILETIME, `0x06` nested TLV container).

### 2.1 Top-Level TLV Map

| Index | Plain Offset | Tag | Value Len | Role & Inner Tags |
| :---: | ---: | :--- | ---: | :--- |
| `0` | `0..12` | `0x80100200` | `4 B` | **Control structure version:** `u32be = 1`. |
| `1` | `12..217` | `0x80110600` | `197 B` | **Zone properties (`zone_props`):** see §2.2. |
| `2` | `217..825` | `0x80130600` | `600 B` | **Exception rules (`exceptions`):** 12 × `0x80510600` records; see §2.3. |
| `3` | `825..3842` | `0x80140600` | `3,009 B` | **Access list (`accesslist`):** recipient key-wrapping slots; see §2.4. |
| `4` | `3842..3937` | `0x00150600` | `87 B` | **Creation / audit record:** `0x80410100` (`u8 = 1`, present flag), `0x00420500` (`8 B` little-endian Windows `FILETIME`), `0x00430400` (`UTF-16LE`), `0x00440400` (`UTF-16LE`), `0x00450200` (`u32be = 5`). Redact string/timestamp fields under `--redact`. |
| `5` | `3937..3954` | `0x00160600` | `9 B` | **Secondary state record:** `0x80410100` (`u8 = 0`, inactive). |
| `6` | `3954..3971` | `0x00170600` | `9 B` | **Tertiary state record:** `0x80410100` (`u8 = 0`, inactive). |
| `7` | `3971..4003` | `0x001A0600` | `24 B` | **Zone policy/counters:** `0x00B00200` (`u32be = 0`), `0x00B10200` (`u32be = 0`). |
| `8` | `4003..4231` | `0x001B0600` | `220 B` | **Trailing integrity seal block (`seal_block`):** see §2.5. |

### 2.2 Zone Properties (`0x80110600`)

| Tag | Type / Size | Observed / Meaning |
| :--- | :--- | :--- |
| `0x80210100` | `u8` (`1 B`) | `1` = encrypted zone (`0` = explicit clear/unencrypted zone; refuse decryption if `!= 1`). |
| `0x80220300` | `16 B` | `zone_id_1` — 16-byte identifier. |
| `0x00230400` | `UTF-16LE` | `zone_label` — human-readable zone label (redact under `--redact`). |
| `0x00240400` | `UTF-16LE` | `zone_drive` — 3-char Windows drive root such as `C:\` (redact under `--redact`). |
| `0x80250300` | `16 B` | `zone_id_2` — primary 16-byte zone UUID (matched by `0x001B0600 -> 0x80110600 -> 0x80240300`). |
| `0x80270200` | `u32be` (`4 B`) | `encryption_mode` — **`107` (`0x6B`, `AES-CBC-CTS-3`)** observed; see §3.1. |
| `0x80260200` | `u32be` (`4 B`) | `encryption_strength` — AES key size in bytes (`32` = AES-256; support `16`, `24`, `32`). |
| `0x80280500` | `16 B` | `zone_iv` — 16-byte global zone IV used to derive per-512-byte-chunk IVs. |
| `0x00310400` | `UTF-16LE` | `zone_path` — initial directory path (redact under `--redact`). |

### 2.3 Exception Rules (`0x80130600 -> 0x80510600`)

Files matching an exception rule in `0x80130600` are left **unencrypted (in clear)** on disk by ZoneCentral. Each `0x80510600` child contains:

* `0x80530400` (`UTF-16LE`): Case-insensitive Windows wildcard pattern (`*` and `?`), e.g. `*.EXE`, `*.DLL`, `*.LNK`, `*.PFX`, `*.P12`, `*.ZAF`, `*.ZC?`, `DESKTOP.INI`, `*.ZED`, DirectX cache wildcards, and the root-level visible control backup file (`__*.ZC*`).
* `0x80540100` (`u8`, optional): `1` when the rule applies recursively to all subdirectories (`10` of the `12` observed rules); absent (or `0`) when the rule applies only at the zone root (`depth == 0`).
* `0x00570200` (`u32be`): Rule flags (`0x01` standard exclusion, `0x11` on `*.ZED`, `0x0A` on root-only internal/system exclusions).

**Matching rule for extraction:**
* Always skip `.zcctl` itself at the zone root (it is container metadata, not user content).
* Normalize `\` to `/` in `0x80530400`. If the pattern contains `/`, match case-insensitively against the entry's slash-separated zone-relative path; otherwise match case-insensitively against the entry's basename (applying to `depth > 0` only when `0x80540100 == 1`).

### 2.4 Access List (`0x80140600`)

Uses the exact same recipient TLV format as `.zed` `_ctlfile` and `.zaf`:

* **`0x80630600` (ZAF / Indirect RSA access):**
  * Observed `[0]` (`1,766 B`): `0x80710400` (`login`), `0x80720300` (`16 B` `zaf_id`), `0x80740500` (`384 B` `zone_key_ciphertext`), `0x807C0200 = 1` (`wrap_cipher_id`), `0x00800500` (`398 B` DER PKCS#1 `RSAPublicKey`, `3072-bit`, `e=65537` — **exact byte-for-byte match with `0x002E0500` of the root `.zaf` file**), `0x807F0400` (`.zaf` filename), `0x00870200 = 160`, `0x00880500`/`0x00890500` (`384 B` renewal proofs), `0x00840500` (`8 B` FILETIME).
  * Observed `[1]` (`1,227 B`): Mandatory RSA-2048 corporate recovery slot (`0x80810100 = 1`, `0x00830200 = 4`, `0x80740500` `256 B`, `0x00800500` `270 B` DER PKCS#1 `RSAPublicKey`).
* **`0x80620600` (X.509 Certificate RSA access):** DER X.509 certificate in `0x807D0500`, `zone_key_ciphertext` in `0x80740500`.
* **`0x80610600` (Direct password access):** Supported by ZoneCentral alongside `.zaf` slots (`0x80780200` hash IDs `21` PKCS#12-SHA1, `22` PKCS#12-SHA256, `43` PBKDF2-HMAC-SHA512; `0x807C0200 = 102` AES-CBC-PKCS#7 wrapping `0x80740500`).

### 2.5 Trailing Control-File Integrity Seal (`0x001B0600`)

Located at the end of the de-obfuscated TLV stream (`plain[4003:4231]`, `228` bytes total). Note that `4003 mod 16 = 3` (mid-AES-block), proving that `0x001B0600` is assembled and MACed in **de-obfuscated plaintext TLV space** prior to outer `AES-128-CBC-STREAM` obfuscation:

* `0x80100200` (`u32be = 1`): Seal format version.
* `0x80110600` (`140 B`): **Wrapped seal-key container**:
  * `0x80200500` (`48 B`): `seal_key_ciphertext` — `AES-CBC(zone_key, seal_key_iv)` + PKCS#7 padding over a 32-byte (or `encryption_strength`-byte) `seal_key`.
  * `0x80210200` (`u32be = 102`): `AES-CBC + PKCS#7` wrap cipher ID.
  * `0x80220500` (`16 B`): `seal_key_iv`.
  * `0x80230300` (`16 B`): `seal_key_id`.
  * `0x80240300` (`16 B`): `bound_zone_id` — **verified identical to `0x80110600 -> 0x80250300` (`zone_id_2`)**, preventing cross-zone seal-block substitution.
* `0x80120600` (`52 B`): **HMAC container**:
  * `0x80300200` (`u32be = 3`): Digest ID (`3 = SHA-256`, matching `.zed` `_seals` `0x80110200 = 3`).
  * `0x80310500` (`32 B`, at `plain[4199:4231]`): `control_hmac` (`HMAC-SHA-256` under `seal_key`).

---

## 3. Symmetric Cipher Modes & In-Place File Decryption

### 3.1 PRIM'X `encryption_mode` (`0x80270200`) Unified Table

ZoneCentral's Common Criteria / ANSSI Security Target (§2.3.2.1, policy `P380`) mandates `CTS-3`. While `.zed` archives write `104` for `AES-CBC-CTS`, `.zcctl` encodes the explicit `CTS-1..3` variants as `104 + {1, 2, 3}`:

| ID | Hex | Name | Block Mode (`>= 16 B` chunks) | Short Chunk (`1..15 B`) |
| ---: | :--- | :--- | :--- | :--- |
| `102` | `0x66` | `AES-CBC` | Standard AES-CBC with PKCS#7 padding (key wrapping only) | N/A (padded to 16 B) |
| `103` | `0x67` | `AES-CBC-STREAM` | CBC on full 16 B blocks; tail `< 16 B` XORed with `AES-ECB(key, prev_ct_or_iv)` | `ct XOR AES-ECB(key, chunkIV)` |
| `104` | `0x68` | `AES-CBC-CTS` | NIST SP 800-38A `CBC-CS3` (unconditional swap when `len > 16`; plain CBC when `len == 16`) | `ct XOR AES-ECB(key, chunkIV)` |
| `105` | `0x69` | `AES-CBC-CTS-1` | NIST SP 800-38A `CBC-CS1` (partial block `Cn-1*` precedes full block `Cn`; plain CBC when `len % 16 == 0`) | `ct XOR AES-ECB(key, chunkIV)` |
| `106` | `0x6A` | `AES-CBC-CTS-2` | NIST SP 800-38A `CBC-CS2` (swaps only when `len > 16 && len % 16 != 0`; plain CBC when `len % 16 == 0`) | `ct XOR AES-ECB(key, chunkIV)` |
| `107` | `0x6B` | `AES-CBC-CTS-3` | NIST SP 800-38A `CBC-CS3` (identical block logic to `104`) | Unsupported in the reader |

### 3.2 Zone File Decryption Rules (Differences from `.zed` Archives)

1. **No zlib compression:** ZoneCentral encrypts files transparently in place without changing file sizes ([ANSSI ST, §2.1.1](https://cyber.gouv.fr/sites/default/files/document_type/ANSSI-Cible-2022_39fr.pdf#page=9)).
   * Empty files (`0 B`) remain `0 B` on disk and decrypt to `0 B`.
2. **512-byte chunking with zone-global IV:**
   * Each encrypted file is processed in independent `512`-byte chunks (`chunk_idx = 0, 1, 2, ...`; final chunk `1..512` bytes).
   * Per [SSTIC 2024, §3.6 (p. 25) & Slide 63](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Article-zed-files__aux_frontires_du_rel-mougey.pdf#page=25), the chunk IV depends **only** on `zone_iv` (`0x80280500`) and `chunk_idx` (there is no `.zed` catalog `file_id` XOR):
     $$\text{chunkIV}(i) = \text{AES-ECB}_{\text{zone\_key}}\!\left(\text{LE128}(i) \oplus \text{zone\_iv}\right)$$
     where $\text{LE128}(i)$ encodes `uint64(i)` in little-endian at bytes `0..8` and zeros at bytes `8..16`.
   * The reader requires a complete AES block in each encrypted chunk. The 15-byte sample did not match the candidate for shorter chunks.

---

## 4. Verification with ZoneCentral

Local interoperability testing confirmed RSAES-PKCS1-v1_5 for wrapping ID `1` and AES-CBC with PKCS#7 for the 32-byte seal key. The seal tag is HMAC-SHA-256 over the decoded TLV bytes preceding record `0x001B0600`. The reader requires a verified seal and matching zone identifier before publishing any files. The 16-, 17-, and 3,648-byte encrypted samples match the plaintext from the corresponding Zed archive.

---

## 5. Implementation Handoff Guide for the Next Agent

These original implementation notes outline a wider format scope. See [ZoneCentral format notes](zonecentral-file-format.md) for the supported profile and fixture results.

### 5.1 Repository Boundary

* **Do NOT modify `libs/go-fde-zed`:** Keep the fork strictly scoped to `.zed` + `.zaf` (`100.0%` coverage, clean for upstream PR).
* **Implement ZoneCentral support in `libs/zc_core/zone.go` (with unit tests in `libs/zc_core/zone_test.go`):**
  * `libs/zc_core` already links Go's standard crypto library, `loadZAF` / `unlockZAF` / `clearPrivateKey` (`libs/zc_core/zaf.go`), `extract` destination staging + hard-link publishing (`libs/zc_core/extract.go`), and `writeAccessRows` / `displayText` (`libs/zc_core/info.go`).

### 5.2 Step-by-Step Changes

1. **`libs/zc_core/zone.go`:**
   * Detect whether a source path is a directory (`os.Stat(path).IsDir()`).
   * Open the zone root via `os.OpenRoot(zonePath)` and read `.zcctl` via `zoneRoot.Open(".zcctl")` after verifying `zoneRoot.Lstat(".zcctl").Mode().IsRegular()` and size `<= 1 MiB`.
   * Parse `.zcctl` envelope (`ZCCTL_DELIM`, version `01 00`, static-key `AES-128-CBC-STREAM`), decode TLVs (`zone_props`, `exceptions`, `accesslist`, `0x00150600` creation time, `0x001B0600` seal block), enforcing `MaxUsers = 64` and KDF iteration limits (`10M` per user / `40M` total).
   * Implement passwordless inspection (`inspectZone`) so `zc_zaf_prepare` matches `zafInfo.PublicKey` against `.zcctl`'s `0x80630600` / `0x80620600` entries **before** prompting for the `.zaf` password (returning `ZC_NO_MATCHING_ACCESS` on mismatch).
   * Implement `unlockZoneWithKey` (`*rsa.PrivateKey`) and `unlockZoneWithPassword` (`0x80610600` PKCS#12 SHA-1/SHA-256 & PBKDF2-HMAC-SHA-512), followed by mandatory `verifyZoneSeal` (`0x001B0600`) and immediate key zeroization on exit.
   * Implement symmetric chunk decryptor for modes `103` (`STREAM`), `104` (`CTS`), `105` (`CTS-1`), `106` (`CTS-2`), and `107` (`CTS-3`) over 512-byte chunks with `chunkIV(i) = AES-ECB(zone_key, LE128(i) XOR zone_iv)` and no zlib decompression.
   * Implement safe zone traversal & atomic extraction (`extractZone`):
     * Refuse `outputDirectory` equal to or nested inside `zonePath` before touching disk.
     * Traverse via `zoneRoot` (`Lstat` every entry): skip root `.zcctl` (`strings.EqualFold(name, ".zcctl")`), reject any symlink or special file (`ZC_INVALID_ARCHIVE`), and reject any subdirectory containing its own `.zcctl` (`ZC_UNSUPPORTED` — nested zone).
     * Stage all files into `.dezed-<rand>` (`0600`) under `os.OpenRoot(outputDirectory)` (copying files that match `0x80130600` exceptions verbatim, or ask/follow project preference; decrypting all non-excluded files in 512-byte chunks), then publish atomically with `dstRoot.Link(temp, relPath)` without overwriting existing files.
   * Implement `formatZoneInfo` for `--info` / `--info --redact` (masking `zone_label`, `zone_drive`, `zone_path`, `0x00150600` strings/timestamp, and recipient logins/keyfile names when `redact != 0`).
2. **Dispatch in `libs/zc_core/extract.go`, `info.go`, `zaf.go` & `CMakeLists.txt`:**
   * Route `zc_extract`, `zc_info`, `zc_zaf_prepare`, `zc_extract_with_zaf`, and `zc_info_with_zaf` to the zone handlers when `archive_path` is a directory, preserving the existing C ABI in `libs/zc_core/include/zc_core.h` and session agent Kind-2 `.zaf` password caching automatically.
   * Add `"${core_source}/zone.go"` to `DEPENDS` in `CMakeLists.txt`.
3. **`apps/zc_cli/main.cpp`:**
   * In `checkSource()`, return `EXIT_SUCCESS` when `source` is a directory and `symlink_status(source / ".zcctl")` is a regular file (removing the `"ZoneCentral folder decryption is unavailable"` stub).
   * Update `--help` and error diagnostics where appropriate (`"archive or zone"`).
4. **Tests & Documentation:**
   * `libs/zc_core/zone_test.go`: Go unit tests covering modes `103..107`, file sizes `0`, `13`, `16`, `17`, `31`, `32`, `33`, `511`, `512`, `513`, `1500` bytes, exception wildcards (root-only vs recursive), tampered `.zcctl` seal rejection, missing `.zcctl` seal rejection, symlink/nested-zone/output-inside-zone refusals, and `--redact`.
   * `tests/extract.py`: Replace the `"decryption is unavailable"` stub assertion in `check_source_option` with end-to-end CLI extraction, `--info --redact`, wrong-ZAF preflight rejection, and tamper rejection against a synthetic zone + synthetic `.zaf` fixture.
   * Update `README.md` and `docs/zonecentral-file-format.md` after verifying authenticated export with a ZoneCentral test zone.
