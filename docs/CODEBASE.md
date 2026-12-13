# Cryptor — Codebase Documentation

Reference documentation for the Cryptor codebase: what each folder does, how the
encryption pipeline flows, the file-format header layout, and how the desktop
application is wired together.

> The user-facing feature documentation lives in [README.md](../README.md); this document
> focuses on the internal structure and design.

---

## 1. Overview

Cryptor is a Windows encryption tool with two visible surfaces and a shared
span-based encryption core:

| Surface | Technology | Purpose |
|---|---|---|
| **Main window** | WPF window hosting a **Blazor WebView** UI | Drag & drop files, pick algorithms, watch per-file progress, encrypt/decrypt inline text |
| **Encryption core** | Pure C# (`Encryption/` + `Interfaces/`) | `IEncryption` implementations for every supported algorithm, built around `ReadOnlySpan<byte>` / `Span<byte>` |
| **File pipeline** | `Services/FileProcessor` | Chunked file encryption/decryption with progress reporting, temp-file replace semantics, and drag & drop |

The app targets `net10.0-windows10.0.17763.0` and is published as a WinExe.
There is no service boundary or elevation: everything runs in the user session.

---

## 2. Solution layout

Solution file: `Cryptor.slnx`.

```
Cryptor/                              # WPF + Blazor host application (WinExe)
├── Components/                          #   Blazor UI (Home.razor: tabs, file grid, progress)
├── Encryption/                          #   one file per algorithm + factory + stream framing
├── Interfaces/                          #   IEncryption contract
├── Services/                            #   FileProcessor (file pipeline), FileDialogService
├── Utilities/                           #   SimdUtilities (unsafe SIMD helpers)
├── wwwroot/ + Resources/                #   web assets and window resources
└── App.xaml.cs, MainWindow.xaml.cs      #   WPF bootstrap

Cryptor.Tests/                         # xUnit test suite for the encryption core
```

Key project facts:

- **`Encryption/`** depends only on `System.Security.Cryptography` (and BCL
  span types). No WPF/Blazor references, so the whole folder can be compiled
  straight into test projects for verification.
- **`Cryptor.Tests`** targets the same TFM and compiles the shared encryption
  sources; tests are run with `dotnet test`.
- `EncryptionType` is a `public` enum whose numeric values are persisted in
  encrypted file headers — see §4.

---

## 3. The encryption pipeline

### 3.1 Core abstraction (`Interfaces/IEncryption.cs`)

Every algorithm implements the same span-based contract:

```
IEncryption : IDisposable
├── int Apply(ReadOnlySpan<byte> source, Span<byte> destination)       // encrypt (or hash)
├── int Remove(ReadOnlySpan<byte> source, Span<byte> destination)      // decrypt (or hash check)
├── string GetKey() / void ChangeKey(string key)
├── EncryptionType GetType()
└── ICryptoTransform? CreateTransform(bool forEncryption)             // continuous stream mode
```

`CreateTransform` returning non-`null` selects the streaming path; returning
`null` selects per-chunk `Apply`/`Remove`. Both paths are allocation-free per
call beyond what the algorithm itself needs.

### 3.2 Algorithm implementations (`Encryption/`)

| Class | Type | Path selected | Notes |
|---|---|---|---|
| `AESGCM` | AES-GCM (AEAD) | `CreateTransform` → `AeadStreamTransform` | Recommended; refactored to share the AEAD framing. |
| `ChaCha20Poly1305` | AEAD | `CreateTransform` → `AeadStreamTransform` | BCL `ChaCha20Poly1305`. |
| `AesCcm` | AEAD | `CreateTransform` → `AeadStreamTransform` | BCL `AesCcm`; nonce/tag sizes constrained by CCM. |
| `ChaCha20` | Stream cipher | Per-chunk `Apply`/`Remove` | Hand-written RFC 8439 core (no BCL class exists); XOR keystream, random 12-byte nonce prefix. |
| `AES` (AES-CBC) | Block cipher | Per-chunk | Legacy; PBKDF2-derived key. |
| `TripleDES` | Block cipher | Per-chunk | Legacy. |
| `XOR` | Obfuscation | Per-chunk | Data tab only; not secure. |
| `SHA256` | Hash | Per-chunk | Data tab only; one-way digest. |

`EncryptionFactory.Create` maps `EncryptionType` → implementation and is the
single place new algorithms need to be registered.

### 3.3 AEAD stream framing (`Encryption/AeadStreamTransform.cs`)

A stateful `ICryptoTransform` that turns the record-at-a-time AEAD API into a
continuous byte stream, so large files never need to be materialized:

```
Encrypted file layout (AEAD algorithms):
┌──────────── header: "{int}\n" (EncryptionType) ────────────┐
├─ record 0 ─ [nonce][tag][ciphertext]  (≤ 64 KiB plaintext) ┤
├─ record 1 ─ [nonce][tag][ciphertext]                       ┤
└─ ...                                                        ┘
```

- `DefaultRecordSize = 65_536` bytes of plaintext per record.
- Every record is sealed independently with a fresh random nonce, so records
  cannot be reordered, duplicated, or truncated without detection.
- Writes of any size (including ragged writes through `CryptoStream`) are
  buffered until a full record can be sealed; reads re-split on record
  boundaries.
- The final (short) record is sealed when the stream is finalized/flushed.

### 3.4 ChaCha20 core (`Encryption/ChaCha20.cs`)

The .NET BCL ships `ChaCha20Poly1305` but no standalone `ChaCha20`, so the
cipher is implemented from RFC 8439:

- `stackalloc` state (`uint[16]`) + a 64-byte keystream buffer; no heap
  allocation per call.
- 32-bit block counter starting at 0; keystream XORed against input
  (encryption and decryption are identical).
- `Apply` writes `[nonce (12 bytes)][ciphertext]` with a random nonce per call.
- Verified against the official RFC 8439 §2.3.2 and §2.4.2 test vectors.
  Watch out: the quarter round rotates `d` and `b`, never `a`.
- **Known limitation:** `FileProcessor` reads ciphertext in fixed-size chunks
  and feeds each chunk to `Apply`/`Remove` independently. Because every chunk
  carries its own 12-byte nonce, chunks are only decryptable when the plaintext
  chunk boundaries divide evenly (the nonce offsets every following chunk).
  Whole-file ChaCha20 therefore requires `file size % (buffer size - 12) == 0`
  to round-trip; single-shot Data-tab use and small files are unaffected.
  The proper fix is a continuous-stream transform (or nonce-per-offset
  keystream mode) in `ChaCha20` — tracked as follow-up work.

---

## 4. File format & backward compatibility

Encrypted files begin with an ASCII header `{int}\n` holding the
`EncryptionType` value, followed by the algorithm-specific payload.

**Never reorder or renumber existing `EncryptionType` values** — they are part
of the on-disk format:

```
None = 0, AES = 1, TripleDES = 2, XOR = 3, SHA256 = 4, Unknown = 5,
Encrypting = 6, Decrypting = 7, AESGCM = 8, ChaCha20Poly1305 = 9,
AesCcm = 10, ChaCha20 = 11
```

New algorithms must always be appended with the next free value.

---

## 5. The file pipeline (`Services/FileProcessor.cs`)

`FileProcessor` drives batch file encryption/decryption from the Blazor UI:

- `DefaultBufferSize = 65_536` bytes per chunk read from the input file.
- Per-chunk output uses a reusable buffer with `PaddingHeadroom = 32` bytes of
  slack for block-cipher padding and nonce/tag prefixes.
- AEAD algorithms with a non-null `CreateTransform` are processed as one
  continuous `CryptoStream` over the whole file; per-chunk algorithms loop
  `Apply`/`Remove`.
- Output names: `.encrypted` / `.decrypted` suffixes; the replace-on-conflict
  option writes to a `.cryptor-tmp` file and swaps it in on completion, so a
  failed operation never leaves the target in a partial state.
- Progress is reported back to the UI per chunk and rendered as the per-row
  progress bar in the Files tab.

`FileDialogService` wraps the WPF file pickers; `Utilities/SimdUtilities.cs`
holds the unsafe SIMD helpers used by checksum-style operations.

---

## 6. The Blazor UI (`Components/Home.razor`)

- Two tabs: **Files** and **Data**, each with its own algorithm dropdown.
- Files tab: drag & drop or file picker populates a grid (single container);
  each row has its own encrypt/decrypt selection, status text, and in-row
  progress bar during the operation. Completed rows are deselected when new
  files are added.
- Password-visibility toggle inside the key field; its state is remembered.
- `ParseFileAlgorithm` / `ParseDataAlgorithm` map dropdown strings to
  `EncryptionType` values.

---

## 7. Notable design decisions

- **Span-first contract.** All transforms operate on caller-provided buffers;
  no per-call heap allocations beyond the algorithm's own needs (nonce/tag,
  keystream state on the stack).
- **One framing for all AEAD.** AES-GCM, ChaCha20-Poly1305, and AES-CCM share
  `AeadStreamTransform`, so the record format, buffering, and CryptoStream
  semantics are identical and tested once.
- **Streaming over whole-file loading.** Large files flow through 64 KiB
  records/chunks; memory usage is constant regardless of file size.
- **Numeric enum stability.** `EncryptionType` values are persisted; the enum
  is append-only by design.
- **Legacy algorithms retained.** AES-CBC, TripleDES, XOR, and SHA-256 remain
  available for old files and simple data use cases, clearly marked legacy in
  the UI.

---

## 8. Build, run, test

```sh
# Restore + build
dotnet build Cryptor.slnx -c Release

# Run the desktop app
dotnet run --project Cryptor

# Tests
dotnet test Cryptor.Tests
```

Notes for contributors:

- On Windows PowerShell, chain commands with `;` (no `&&`).
- When adding an algorithm: implement `IEncryption`, append a new
  `EncryptionType` value, register it in `EncryptionFactory`, and add it to
  the dropdowns and parse methods in `Home.razor`.
- Verify stream ciphers against published test vectors before shipping; the
  ChaCha20 implementation was validated this way.

---

## 9. Testing (`Cryptor.Tests`)

The test project compiles the shared `Encryption/` sources directly and covers
round-trips for every algorithm:

- Small and multi-record (200 KB) round-trips through `Apply`/`Remove`.
- `CryptoStream` transform path with ragged write/read sizes.
- RFC 8439 known-answer vectors for the ChaCha20 core.

Run with `dotnet test Cryptor.Tests`.