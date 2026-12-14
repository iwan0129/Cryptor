# Cryptor

<p align="center">
  <img src="Cryptor/Resources/Cryptor.png" alt="Cryptor logo" width="144">
</p>

<p align="center">
  <a href="https://github.com/iwan0129/Cryptor/actions/workflows/ci.yml">
    <img src="https://github.com/iwan0129/Cryptor/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
</p>

<p align="center">
  <strong>Encrypt and decrypt files and text, locally</strong><br>
  A Windows desktop app for protecting files and plain text with modern, span-efficient encryption. Choose between authenticated ciphers (AES-GCM, ChaCha20-Poly1305, AES-CCM), a fast stream cipher (ChaCha20), and legacy algorithms for old files. Everything happens locally; nothing is ever sent anywhere.
</p>

## App preview

<p align="center">
  <img src="Images/Screenshot.png" alt="Cryptor showing the Files tab with encryption settings and the selected-files list" width="1000">
</p>

## Features

- **File encryption** — encrypt or decrypt whole files from the Files tab. Add files with the picker or drag & drop them onto the window; each file appears in a grid with its own selection checkbox, status, and progress bar during the operation. Files already processed are deselected automatically when new files are added.
- **Replace original** — optionally overwrite source files instead of writing `.encrypted`/`.decrypted` copies. The replacement is staged through a temp file, so a failed operation never leaves a partial target.
- **Inline text encryption** — the Data tab encrypts or decrypts plain text directly, including XOR obfuscation and SHA-256 hashing for quick one-off work.
- **Authenticated algorithms** — AES-GCM (recommended), ChaCha20-Poly1305, and AES-CCM provide integrity verification on top of confidentiality; tampered or wrong-key data fails loudly instead of decrypting to garbage.
- **Fast stream cipher** — ChaCha20 (RFC 8439) is fast and span-friendly but provides confidentiality only.
- **Legacy compatibility** — AES-CBC, TripleDES, XOR, and SHA-256 remain available so files encrypted with older versions stay readable.
- **Streaming, allocation-free pipeline** — files flow through pooled 64 KiB buffers and span-based transforms; memory use stays constant regardless of file size, and authenticated ciphers are processed as one continuous record stream.
- **Configurable buffer size** — tune the processing chunk size (default 65,536 bytes) in the settings panel.
- **Password reveal toggle** — an eye icon inside each key field shows or hides the password; its state is remembered between uses.
- **Local by design** — all encryption happens in-process; no network access is involved.

## Supported algorithms

| Algorithm | Type | Integrity | Notes |
|---|---|---|---|
| AES-GCM | AEAD (AES) | Poly1305 tag | Recommended. Continuous stream framing. |
| ChaCha20-Poly1305 | AEAD (stream) | Poly1305 tag | High performance without AES hardware acceleration. |
| AES-CCM | AEAD (AES) | CBC-MAC tag | Authenticated alternative to AES-GCM. |
| ChaCha20 | Stream cipher | None | RFC 8439; confidentiality only. |
| AES-CBC | Block cipher | None | Legacy compatibility. |
| TripleDES | Block cipher | None | Legacy compatibility. |
| XOR | Obfuscation | None | Data tab only. Not secure. |
| SHA-256 | Hash | n/a | Data tab only. One-way digest. |

## Requirements

- Windows 10 (1809+) or Windows 11
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- WebView2 runtime (preinstalled on Windows 10/11)

## Build

```bash
# Restore NuGet packages
dotnet restore Cryptor.slnx

# Build
dotnet build Cryptor.slnx -c Release
```

## Run

```bash
dotnet run --project Cryptor
```

## Publish

```bash
dotnet publish Cryptor/Cryptor.csproj -c Release -r win-x64 --self-contained
```

The publish output is a single self-contained executable (`Cryptor.exe`) with all content bundled inside it.

## Architecture

```
Cryptor.slnx
├── Cryptor/                      # WPF + Blazor WebView host application (WinExe)
│   ├── Components/
│   │   └── Home.razor            # Tabs, file grid, drag & drop, progress, key fields
│   ├── Interfaces/
│   │   └── IEncryption.cs        # Span-based Apply/Remove/CreateTransform contract
│   ├── Encryption/
│   │   ├── AeadStreamTransform.cs     # Shared [nonce][tag][ciphertext] record framing
│   │   ├── AESGCM.cs                  # AES-GCM (recommended)
│   │   ├── ChaCha20Poly1305.cs        # AEAD via BCL
│   │   ├── AesCcm.cs                  # AEAD via BCL
│   │   ├── ChaCha20.cs                # Hand-written RFC 8439 core
│   │   ├── AES.cs / TripleDES.cs      # Legacy block ciphers
│   │   ├── XOR.cs / SHA256.cs         # Data-tab helpers
│   │   └── EncryptionFactory.cs       # EncryptionType -> implementation
│   ├── Services/
│   │   ├── FileProcessor.cs           # Streaming file pipeline, header format, progress
│   │   └── FileDialogService.cs       # WPF file pickers
│   ├── Utilities/
│   │   └── SimdUtilities.cs           # Unsafe SIMD helpers
│   ├── wwwroot/                       # Blazor UI assets
│   └── MainWindow.xaml(.cs)           # WPF window hosting BlazorWebView
├── Cryptor.Tests/                # MSTest suite for the encryption core
├── docs/
│   └── CODEBASE.md                # Internal reference documentation
└── Images/Screenshot.png
```

### Key design decisions

- **Span-first contract.** Every transform operates on caller-provided buffers; no per-call heap allocations beyond what the algorithm itself needs.
- **One framing for all AEAD ciphers.** AES-GCM, ChaCha20-Poly1305, and AES-CCM share `AeadStreamTransform`, so the record format and streaming semantics are implemented and tested once.
- **Append-only format enum.** Encrypted files begin with an ASCII header `{int}\n` holding the algorithm id. Numeric `EncryptionType` values are persisted on disk and must never be reordered; new algorithms are appended.

## Testing

```bash
dotnet test Cryptor.Tests
```

Covers round-trips for every algorithm, key rotation, SHA-256 known hash, SIMD XOR, and file-level encrypt/decrypt round-trips.

## License

Distributed under the GPL-3.0 License. See `LICENSE` for more information.