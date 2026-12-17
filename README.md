<div align="center">

<img src="docs/images/icon-512.png" width="96" alt="">

# FindHash

**Hash, verify, identify and encrypt. Offline, on Windows, macOS and Linux.**

A desktop app and a native command-line tool, built on one tested .NET 10 core.

**[Website and live demo](https://bseptember.github.io/findhash/)** · **[Download](https://github.com/bseptember/findhash/releases/latest)** · [Changelog](CHANGELOG.md)

[![CI](https://github.com/bseptember/findhash/actions/workflows/ci.yml/badge.svg)](https://github.com/bseptember/findhash/actions/workflows/ci.yml)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)](https://dotnet.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE.txt)

</div>

![The Hash page: a name, an email address and a phone number, their SHA-256 digests, and a warning under each that explains how easily it can be guessed back](docs/screenshots/hash.png)

## Four tools in one window

### Hash: see why a plain hash does not hide personal data

Type a name, an email address or a phone number and get its digest in SHA-2, SHA-3, SHA-1, MD5,
CRC-32 or XXH3, as hex, HEX or Base64. Under each value FindHash explains how easily the digest
can be guessed back: a 10-digit phone number has only 10 billion possibilities, and one GPU tries
them all in under a second. Turn on **Secret key (HMAC)** and the digests become keyed, so nobody
without the key can test guesses. **Encrypt these details** carries the values to the Encrypt page.

### Files: checksum and verify downloads

Drop a file anywhere on the window. Every selected algorithm comes from the same single streaming
read, so a 4 GB ISO is read once whether you want one digest or eleven. Paste what the publisher
printed and FindHash finds the algorithm and the format and tells you whether you have the
published file. It reads:

- bare hex or Base64 digests
- `sha256sum` / `md5sum` lines and whole `SHA256SUMS` files
- BSD tags from `shasum --tag` and `openssl dgst`
- Subresource Integrity (`sha384-…`) and OCI digests (`sha256:…`)
- PowerShell `Get-FileHash` output and `CertUtil -hashfile` output

If the checksum needs an algorithm you have not selected, it is computed on demand. Weak and broken
algorithms are labelled as such.

![The Files page: a 48 MB zip hashed with SHA-256, SHA-512, SHA-1 and MD5, verified against a pasted sha256sum line](docs/screenshots/files.png)

### Encrypt: lock details with a passphrase, and watch tampering get caught

Seal a set of labelled details or a free-text message into a token such as `fh1.AQEACS…`. The token
is AES-256-GCM ciphertext under a key derived from your passphrase, and it opens on any machine,
in the app or with `findhash decrypt`. The passphrase is the only key and it is never stored. A
strength meter estimates its entropy as you type.

Every token from the session is listed with a **Tamper test**: it flips one random bit inside the
ciphertext and tries to decrypt. The authentication tag no longer verifies, so nothing at all is
decrypted, and FindHash names the bit it changed.

| Encrypt and decrypt | One flipped bit |
| --- | --- |
| ![Details encrypted into a token and decrypted again, with the AES-256-GCM tag verified](docs/screenshots/encrypt.png) | ![A tamper test: one bit flipped, decryption refused with "Tampering detected"](docs/screenshots/tamper.png) |

### Identify: name any hash and find the exact recipe

Paste a string and FindHash says what it is:

- raw digests, by length and encoding
- password hashes with their parameters: bcrypt, Argon2, yescrypt, sha512crypt, scrypt, Django,
  Werkzeug, passlib, ASP.NET Identity, LDAP `{SSHA}`, Cisco type 8 and 9, NTLM
- Subresource Integrity values
- look-alikes that are not hashes at all: JWTs, UUIDs and FindHash tokens

Give it the input as well and it tries every algorithm of that length with trimming, letter case,
trailing newlines, UTF-16 and your HMAC key, then names the exact recipe, such as
`SHA-256(text + "\n")`, the classic `echo` bug.

| Recipe finder | Password hash parameters |
| --- | --- |
| ![SHA-256 identified, and the recipe SHA-256(text + "\n") found for "hello"](docs/screenshots/identify.png) | ![An Argon2id password hash with its version, memory, iterations and parallelism](docs/screenshots/identify-argon2.png) |

### Light or dark

| | |
| --- | --- |
| ![The Hash page in the light theme](docs/screenshots/hash-light.png) | ![The Files page in the light theme](docs/screenshots/files-light.png) |
| ![The Encrypt page in the light theme](docs/screenshots/encrypt-light.png) | ![The Identify page in the light theme](docs/screenshots/identify-light.png) |

## Install

Tagged versions are built, tested and published on the
[Releases](https://github.com/bseptember/findhash/releases) page by the release workflow:

| | Desktop app | Command line |
| --- | --- | --- |
| Windows x64 | `FindHash-<version>-win-x64.zip` | `findhash-cli-<version>-win-x64.zip` |
| macOS, Apple silicon | `FindHash-<version>-osx-arm64.zip` | `findhash-cli-<version>-osx-arm64.tar.gz` |
| Linux x64 | `FindHash-<version>-linux-x64.tar.gz` | `findhash-cli-<version>-linux-x64.tar.gz` |

Each release carries a `SHA256SUMS` file. Check your download with FindHash itself:

```bash
findhash check --ignore-missing SHA256SUMS
```

The desktop app is self-contained: no .NET install needed. The macOS app is ad-hoc signed but not
notarized, so the first launch needs **System Settings → Privacy & Security → Open Anyway**, or:

```bash
xattr -dr com.apple.quarantine FindHash.app
```

## Command line

`findhash` is a single native executable of about 4 MB that starts instantly and needs no runtime.

| Command | What it does |
| --- | --- |
| `text [TEXT…]` | Hash text, or standard input when no text is given |
| `file PATH…` | Hash files with any number of algorithms in one pass |
| `verify PATH EXPECTED` | Check a file against a digest, a checksum line or a `SHA256SUMS` file |
| `check SUMSFILE` | Verify every file a checksum file lists, like `sha256sum -c` |
| `identify STRING` | Work out what kind of hash, token or digest a string is |
| `encrypt [TEXT…]` | Encrypt text with a passphrase |
| `decrypt [TOKEN\|FILE]` | Decrypt a token, given directly or in a file, including details sealed in the desktop app |
| `algorithms` | List the supported algorithms and how safe each one is |

```console
$ findhash text hello -a sha256,md5
SHA-256   2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
MD5       5d41402abc4b2a76b9719d911017c592

$ findhash verify release.zip SHA256SUMS
✓ OK        release.zip matches its SHA-256 checksum

$ findhash identify 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03 -p hello
Raw digest  64 hex characters = 32 bytes (256 bits)
  ● SHA-256                      likely    The workhorse: TLS, Bitcoin, package managers, download pages.
  ● SHA3-256                     possible  256-bit SHA-3 (Keccak with FIPS 202 padding).
  …
✓ SHA-256(text + "\n")
    A trailing newline was hashed too. echo adds one: use echo -n or printf '%s'.

$ findhash encrypt "meet at noon" > note.fh
Passphrase:
Repeat passphrase:
$ findhash decrypt note.fh
Passphrase:
meet at noon
```

Useful options:

- `-a sha256,sha512` picks algorithms (`-a all` for every one); `-f base64` changes the output.
- `-k KEY` or `--hmac-key-file PATH` makes `text` a keyed hash (HMAC).
- `-p TEXT` makes `identify` search for the recipe that turns TEXT into the hash.
- `decrypt --json` prints `{"kind":"text",…}` or `{"kind":"record","fields":[…]}` for scripts.
- Passphrases are prompted for without echo, or read from `FINDHASH_PASSPHRASE`.
- `NO_COLOR` turns colours off, as does piping the output.

Exit codes: `0` success or match, `1` mismatch, failed decryption or I/O error, `2` usage error.

### Docker

The image holds only the native CLI on a distroless base (about 56 MB) and runs as a non-root user:

```bash
docker build -t findhash .
docker run --rm -v "$PWD:/data" findhash file ubuntu.iso -a sha256,sha512
docker run --rm -v "$PWD:/data" findhash check --ignore-missing SHA256SUMS
printf hello | docker run --rm -i findhash text
```

## How the encryption works

```text
fh1.  base64url( 01 | 01 | iterations | salt | nonce | ciphertext | tag )
                 ver  kdf   uint32 BE   16 B   12 B    n + 1 B      16 B
```

- **Key:** PBKDF2-HMAC-SHA256 over the passphrase with a random 128-bit salt and 600,000
  iterations, the OWASP recommendation. The count is stored in the token, so it can rise in later
  versions without breaking old tokens. Passphrases are Unicode-normalized (NFC) first, so `café`
  opens the same token whichever way the keyboard composed the `é`.
- **Cipher:** AES-256-GCM with a fresh random 96-bit nonce. The whole header is authenticated as
  associated data, so not even the iteration count can be changed without detection.
- **Payload:** one type byte, then UTF-8 text or a JSON array of labelled fields, so `"ab" + "c"`
  and `"a" + "bc"` stay different.
- **Failures look alike:** a wrong passphrase and a modified token fail with the same message, so
  the error tells an attacker nothing. Derived keys are wiped from memory after use.

What it does not do: a token reveals roughly how long its contents are, and nothing can recover
data if the passphrase is lost.

**Offline by design.** FindHash has no network code: no telemetry, no update checks, no
accounts. Nothing you type or drop leaves your computer.

**Hashing is not anonymization.** Names, email addresses and phone numbers come from small,
guessable sets, so their plain digests can be reversed by trying candidates. To pseudonymize
personal data, use a keyed hash (HMAC) and keep the key secret, which is what the Hash page shows.

## What changed since 1.0

| | 1.0 | 2.0 |
| --- | --- | --- |
| Platforms | Windows only: WinForms on .NET 6, out of support since November 2024 | Windows, macOS and Linux on .NET 10 (LTS), plus a native CLI and a container image |
| Encryption key | Random at start-up and never saved: every token was lost when the app closed | Derived from your passphrase: tokens open anywhere, any time |
| IV | One IV for the whole session, reused for every message | A fresh random salt and nonce for every token |
| Integrity | AES-CBC without authentication: altered ciphertext went unnoticed | AES-256-GCM: any change is rejected |
| Your details | Joined with no separator, so the fields could not be told apart again | Kept as labelled fields that round-trip exactly |
| Hashing | Unsalted SHA-256 of personal data, described as irreversible | Exposure warnings, HMAC, 11 algorithms, file hashing, checksum verification and identification |
| Quality | No tests; build output committed to the repository | 150+ core, CLI and headless UI tests on three operating systems in CI; tagged releases with checksums |

## Project layout

```text
src/FindHash.Core     Hashing, verification, identification and encryption. No UI.
src/FindHash.Cli      The findhash command, compiled ahead of time to native code.
src/FindHash.App      The Avalonia desktop app (MVVM with CommunityToolkit.Mvvm).
tests/                xUnit v3: core and CLI tests, and headless UI tests that drive the real app.
```

## Build from source

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
git clone https://github.com/bseptember/findhash
cd findhash
dotnet test FindHash.slnx
dotnet run --project src/FindHash.App
dotnet run --project src/FindHash.Cli -- text hello
```

Publish the native CLI (needs clang on Linux, the Xcode command line tools on macOS, or the C++
build tools on Windows):

```bash
dotnet publish src/FindHash.Cli -c Release -r linux-x64 -o out
```

The screenshots above are rendered from the real UI by a headless test:

```bash
FINDHASH_SCREENSHOTS=docs/screenshots dotnet test tests/FindHash.App.Tests --filter "FullyQualifiedName~Screenshots"
```

To publish a release, push a tag such as `v2.0.0`. The release workflow tests every platform,
packages the app and the CLI, and attaches everything with a `SHA256SUMS` file.

## License

[MIT](LICENSE.txt). FindHash includes third-party icons and fonts: see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
