# Changelog

## 2.0.0

A rewrite of FindHash as a cross-platform desktop app and a native command-line tool, built on
one tested .NET 10 core.

### Added

- **Windows, macOS and Linux.** The desktop app moves from WinForms to Avalonia, with light and
  dark themes.
- **`findhash` command line.** A single native executable (Native AOT) with the commands `text`,
  `file`, `verify`, `check`, `identify`, `encrypt`, `decrypt` and `algorithms`. There is also a
  distroless container image.
- **File hashing.** Any number of algorithms are computed from one streaming read.
- **Checksum verification.** FindHash reads bare hex or Base64 digests, `sha256sum` and BSD-tag
  lines, whole `SHA256SUMS` files, Subresource Integrity, OCI digests, and `Get-FileHash` and
  `CertUtil` output. `check --ignore-missing` verifies one download against a full release list.
- **Hash identification.** It recognizes raw digests and password-hash formats (bcrypt, Argon2,
  yescrypt, sha512crypt, scrypt, Django, ASP.NET Identity, NTLM and more), and finds the recipe
  that produced a digest from a known input.
- **Exposure warnings.** It explains how quickly a plain digest of a name, an email address or a
  phone number can be guessed back. It also adds HMAC (keyed hashing) and 11 algorithms.

### Changed

- **Encryption** is now AES-256-GCM. Its key comes from a passphrase with PBKDF2-HMAC-SHA256
  (600,000 iterations), and every token gets a fresh random salt and nonce. Tokens open on any
  machine, in the app or with `findhash decrypt`, and any change to a token is rejected.
- **Encrypted details** are stored as labelled fields that come back exactly as entered.

### Removed

- **The 1.x encryption.** It used a key that was lost when the app closed, reused its IV, and used
  unauthenticated AES-CBC. Tokens from 1.x could not be decrypted after a restart, so they cannot be
  migrated.

### Downloads

Desktop app and command line for Windows x64, macOS on Apple silicon and Linux x64, with a
`SHA256SUMS` file. To check a download:

```bash
findhash check --ignore-missing SHA256SUMS
```

The macOS app is ad-hoc signed but not notarized. On first launch, open it from **System Settings →
Privacy & Security → Open Anyway**.
