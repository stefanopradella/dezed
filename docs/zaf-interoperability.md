# ZoneCentral ZAF v0100 interoperability notes

These observations come from one ZoneCentral-produced standalone ZAF v0100 file and a matching `.zed` v2 container.

- The standalone ZAF starts with a 256-byte warning preamble before its format header.
- The container stores the indirect recipient as record `0x80630600`. Field `0x00800500` holds the DER PKCS#1 RSA public key, which matches field `0x002E0500` in the ZAF. Field `0x807F0400` holds the referenced filename. The reader matches the key by modulus and public exponent, so renaming the access file preserves the match.
- Extraction succeeded on the observed pair using the supplied ZAF password. Generated RSA-2048 and RSA-3072 cases verified that the password and RSA access paths return identical file contents. [Reader and tests](https://github.com/stefanopradella/zed/commit/f64baf0471e80998d84915e7e34f9e01e2dc1930)
