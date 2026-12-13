[![commit-activity]][commit-url]
![repo-size]
![downloads-shield]
![followers]
[![paypal-donate]][paypal-url]
[![forks-shield]][forks-url]
[![stars-shield]][stars-url]
[![issues-shield]][issues-url]
[![license-shield]][license-url]


<!-- PROJECT LOGO -->
<br />
<p align="center">
  <!--
  <a href="https://github.com/iwan0129/Cryptor">
    <img src="images/logo.png" alt="Logo" width="80" height="80">
  </a>
  -->
  
  <h3 align="center">Cryptor</h3>

  <p align="center">
    Tool to Encrypt/Decrypt Data and Files
    <br />
    <a href="https://github.com/iwan0129/Cryptor"><strong>Explore the docs »</strong></a>
    <br />
    <br />
    <a href="https://github.com/iwan0129/Cryptor">View Demo</a>
    ·
    <a href="https://github.com/iwan0129/Cryptor/issues">Report Bug</a>
    ·
    <a href="https://github.com/iwan0129/Cryptor/issues">Request Feature</a>
  </p>
</p>


## Table of Contents

* [About the Project](#about-the-project)
  * [Built With](#built-with)
* [Getting Started](#getting-started)
  <!--* [Prerequisites](#prerequisites)-->
  * [Installation](#installation)
* [Usage](#usage)
* [Roadmap](#roadmap)
* [Contributing](#contributing)
* [License](#license)
* [Contact](#contact)
* [Acknowledgements](#acknowledgements)

## App preview

![Cryptor showing the Files tab with encryption settings and the selected-files list](Images/Screenshot.png)

## About The Project

<!-- [![Product Name Screen Shot][product-screenshot]](https://example.com) -->

### Built With
C# 13<br>
.NET 10 (net10.0-windows10.0.17763.0)<br>
WPF host with Blazor (WebView2) UI

## Getting Started

### Prerequisites
* .NET 10 SDK
* Windows 10 version 17763 or higher (WebView2 runtime)

### Installation

Clone the repo
```sh
git clone https://github.com/iwan0129/Cryptor.git
```

## Usage

Cryptor offers two workflows in its two tabs:

* **Files tab** — encrypt or decrypt whole files. Drag & drop files or use the
  file picker; each file gets its own entry in the list with a per-file status
  and progress bar. Supports the replace-on-conflict option.
* **Data tab** — encrypt or decrypt plain text directly.

### Supported algorithms

| Algorithm | Type | Integrity | Notes |
|---|---|---|---|
| AES-GCM | AEAD (AES) | ✅ Poly1305 tag | Recommended. Continuous Span-based stream framing. |
| ChaCha20-Poly1305 | AEAD (stream) | ✅ Poly1305 tag | High performance, Span-based stream framing. |
| AES-CCM | AEAD (AES) | ✅ CBC-MAC tag | Span-based stream framing. |
| ChaCha20 | Stream cipher | ❌ | RFC 8439 implementation; encryption only. |
| AES-CBC | Block cipher | ❌ | Legacy compatibility. |
| TripleDES | Block cipher | ❌ | Legacy compatibility. |
| XOR | Obfuscation | ❌ | Data tab only. Not secure. |
| SHA-256 | Hash | n/a | Data tab only. One-way digest. |

Encrypted files store the algorithm identifier in their header; all current
formats remain backward compatible.

## Architecture notes

* All encryption transforms operate on `ReadOnlySpan<byte>` / `Span<byte>`
  over reusable buffers to avoid per-call allocations.
* The AEAD ciphers share `AeadStreamTransform`, a stateful `ICryptoTransform`
  framing `[nonce][tag][ciphertext]` records (64 KiB) so large files stream
  without materializing them in memory.
* `EncryptionType` numeric values are persisted in file headers and must never
  be reordered.

## Roadmap

See the [open issues](https://github.com/iwan0129/Cryptor/issues) for a list of proposed features (and known issues).

## Contributing

Contributions are what make the open source community such an amazing place to be learn, inspire, and create. Any contributions you make are **greatly appreciated**.

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## License

Distributed under the GPL-3.0 License. See `LICENSE` for more information.

## Contact

uzunow0129@gmail.com

## Acknowledgements
* [Img Shields](https://shields.io)
* [Choose an Open Source License](https://choosealicense.com)
* [GitHub Pages](https://pages.github.com)


[contributors-shield]: https://img.shields.io/github/contributors/iwan0129/Cryptor.svg?style=for-the-badge
[contributors-url]: https://github.com/iwan0129/Cryptor/graphs/contributors
[forks-shield]: https://img.shields.io/github/forks/iwan0129/Cryptor.svg?style=for-the-badge
[forks-url]: https://github.com/iwan0129/Cryptor/network/members
[stars-shield]: https://img.shields.io/github/stars/iwan0129/Cryptor.svg?style=for-the-badge
[stars-url]: https://github.com/iwan0129/Cryptor/stargazers
[issues-shield]: https://img.shields.io/github/issues/iwan0129/Cryptor.svg?style=for-the-badge
[issues-url]: https://github.com/iwan0129/Cryptor/issues
[license-shield]: https://img.shields.io/github/license/iwan0129/Cryptor.svg?style=for-the-badge
[license-url]: https://github.com/iwan0129/Cryptor/blob/master/LICENSE
[product-screenshot]: Images/Screenshot.png
[repo-size]: https://img.shields.io/github/repo-size/iwan0129/Cryptor.svg?label=repository%20size&style=for-the-badge
[commit-activity]: https://img.shields.io/github/commit-activity/m/iwan0129/Cryptor.svg?style=for-the-badge
[commit-url]: https://github.com/iwan0129/Cryptor/commits/master
[followers]: https://img.shields.io/github/followers/iwan0129?style=for-the-badge
[paypal-url]: https://paypal.me/iwan0129?locale.x=en_US
[paypal-donate]: https://img.shields.io/badge/donate-PayPal-104098.svg?style=for-the-badge&logo=PayPal
[downloads-shield]: https://img.shields.io/github/downloads/iwan0129/Cryptor/total.svg?style=for-the-badge
