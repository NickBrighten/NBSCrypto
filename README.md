[![CodeQL](https://github.com/NickBrighten/NBSCrypto/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/NickBrighten/NBSCrypto/actions/workflows/github-code-scanning/codeql) [![GitHub Advanced Security](https://github.com/NickBrighten/NBSCrypto/actions/workflows/agents/github-advanced-security/badge.svg)](https://github.com/NickBrighten/NBSCrypto/actions/workflows/agents/github-advanced-security)

<sup>
<pre>
╭╮╷╭╮ ╭─╮╭─╴╭─╮╷ ╷╭─╮╶┬╴╭─╮
│╰┤├┴╮╰─╮│  ├┬╯╰┬╯├─╯ │ │ │
╵ ╵╰─╯╰─╯╰─╴╵╰╴ ╵ ╵   ╵ ╰─╯
</pre>
</sup>

# NBSCrypto - Lightweight Cryptography Framework for Apple Platforms
**NBSCrypto** is an open-source, zero-dependency cryptography library written in **C and Objective-C** for **iOS, iPadOS, macOS, tvOS and watchOS**. Designed for seamless intregation into **Swift** and **Objective-C** projects via `.framework` and/or `.xcframework`. It provides a wide collection of symmetric block and stream ciphers, cryptography hash functions, password hashing algorithms (KDFs), and message authentication codes (MACs).
<br/>
<br/>

# Table of Content
- [Key Features & Use Cases](#key-features--use-cases)
- [Precompiled Builds](#precompiled-builds)
- [Integration](#integration)
- [Test Vectors (KATs)](#test-vectors-kats))
- [Collaboration](#collaboration)
- [Supported Cipher-Algorithms](#supported-cipher-algorithms)
- [Supported Hash-Algorithms](#supported-hash-algorithms)
- [Supported KDF-Algorithms](#supported-key-derivation-function-kdf)
- [Supported MAC-Algorithms](#supported-mac-algorithms)
#
<br/>

# Key Features & Use Cases
* **Broad Algorithm Coverage:**
Over 45+ symmetric ciphers, 50+ hash and checksum algorithms, modern key delivered password functions (KDFs), and 12+ MAC schemes in one lightweight package.

* **Apple Ecosystem Ready:**
Support deployment targets starting from iOS 9.0, macOS 10.10, tvOS 9.0 and watchOS 2.0 on both physical devices and simulators.

* **Verified Correctness:**
Validated against official Known Answer Test (KAT) to ensure standard-compliant cryptographic output.

* **Easy Integrations:**
Ready-to-Build Xcode targets and precompiled `.framework` `.xcframework` bundles for Swift and Objective-C apps.
#
<br/>

# Precompiled Builds
Precompiled builds will be available as multiple tagets `.xcframework` for production/deployment and simulators [here](https://github.com/NickBrighten/NBSCrypto/releases).

>[!NOTE]
>An XCFramework `.xcframework` is Apple's recommended, modern format for distributing compiled binary code and frameworks. It allows developers to bundle libraries supporting multiple platforms, such as iOS, iPadOS, macOS, tvOS, visionOS and watchOS, into a single, unified package that works on both physical devices and simulators.
#
<br/>

# Integration
It is possible to use the `.framework` or `.xcframework` in both Swift and Objective-C.

To integrate the `.framework` or `.xcframework` into an Objective-C project, you can use our guide: [Integrate NBSCrypto to an Objective-C Project](/Integrate_into_Objective-C.md) and to integrate it into a Swift project, you can use our guide: [Integrate NBSCrypto to an Swift Project](/Integrate_into_Swift.md).
#
<br/>

# Test Vectors (KATs)
A Known Answer Test (KAT) in security is a specific test method used to verify that a cryptographic algorithm works correctly.
KATs (Test Vectors) for ciphers and hashes are being gradually added and updated here [here](/KATs/).
#
<br/>

# Collaboration
Feel free and collaborate with us and others to bring up this repository.\
Please keep in mind a few important things to ensure smooth collaboration.
<br/>

## Branches
>[!CAUTION]
>Please be aware, that all branches besides `main` can and will be force-pushed, rebased and/or removed!

If you want to rely on such an unstable branch, create your own fork of this repository to make sure nothing breaks for you.
<br/>

## Submitting Patches & Reviews
>[!IMPORTANT]
>Please branch off from `dev` if you want to submit a patch.\
>Patch integration will be faster if tests and documentation are included.

We're using Pull Request reviews to make sure that the code is in line with the existing code base.\
Please have a look [here](https://help.github.com/articles/approving-a-pull-request-with-required-reviews/) to get an idea of the approach.
#
<br/>
<br/>

# Supported Cipher-Algorithms
- __AEGIS__
    - BIT-LENGTH: `128` `256`
    - MODES: `NONE`
- __AES / RIJNDAEL__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __ANUBIS / ANUBIS-TWEAK__
    - BIT-LENGTH: `128` `160` `192` `224` `256` `288` `320`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __ARIA__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __BLOWFISH__
    - BIT-LENGTH: `128` up to `576`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __CAMELLIA__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __CAST-5__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __CAST-6__
    - BIT-LENGTH: `128` `160` `192` `224` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __CHACHA8__
    - BIT-LENGTH: `128` `256`
    - MODES: `CHACHA8POLY1305`
- __CHACHA12__
    - BIT-LENGTH: `128` `256`
    - MODES: `CHACHA12POLY1305`
- __CHACHA20__
    - BIT-LENGTH: `128` `256`
    - MODES: `CHACHA20POLY1305`
- __DES__
    - BIT-LENGTH: `64`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __DES-EDE / DES-EDE2__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __DES3 / DES-EDE3__
    - BIT-LENGTH: `192`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __DES-X__
    - BIT-LENGTH: `192`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __IDEA__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __KASUMI / A5-3__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __KHAZAD__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __KUZNYECHIK__
    - BIT-LENGTH: `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __LEA__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __MAGMA__
    - BIT-LENGTH: `256`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OFB`
- __MARS__
    - BIT-LENGTH: `128` `160` `192` `224` `256` `288` `320` `352` `384` `416` `448`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __MULTI2__
    - BIT-LENGTH: `320`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OFB`
- __NOEKEON__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __PRESENT__
    - BIT-LENGTH: `80` `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __RABBIT__
    - BIT-LENGTH: `128`
    - MODES: `none`
- __RC2__
    - BIT-LENGTH: `1024`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __RC4__
    - BIT-LENGTH: `2048`
    - MODES: `none`
- __RC5__
    - BIT-LENGTH: `1024`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __RC6__
    - BIT-LENGTH: `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __SAFER-K64 / SAFER-SK64__
    - BIT-LENGTH: `64`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __SAFER-K128 / SAFER-SK128__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __SAFER+__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __SALSA8__
    - BIT-LENGTH: `128` `256`
    - MODES: `none`
- __SALSA12__
    - BIT-LENGTH: `128` `256`
    - MODES: `none`
- __SALSA20__
    - BIT-LENGTH: `128` `256`
    - MODES: `none`
- __SEED__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __SERPENT__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __SKIPJACK__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __SM4__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __SOBER128__
    - BIT-LENGTH: `128`
    - MODES: `none`
- __SOSEMANUK__
    - BIT-LENGTH: `128` `256`
    - MODES: `none`
- __TEA__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __TRIVIUM__
    - BIT-LENGTH: `80`
    - MODES: `none`
- __TWOFISH__
    - BIT-LENGTH: `128` `192` `256`
    - MODES: `CBC` `CCM` `CFB` `CTR` `EAX` `ECB` `F8` `GCM` `GCM-SIV` `LRW` `OCB` `OCB3` `OFB` `SIV` `XTS`
- __XSALSA8__
    - BIT-LENGTH: `256`
    - MODES: `none`
- __XSALSA12__
    - BIT-LENGTH: `256`
    - MODES: `none`
- __XSALSA20__
    - BIT-LENGTH: `256`
    - MODES: `none`
- __XTEA__
    - BIT-LENGTH: `128`
    - MODES: `CBC` `CFB` `CTR` `EAX` `ECB` `F8` `OCB` `OFB`
- __ZUC__
    - BIT-LENGTH: `128` `256`
    - MODES: `none`
#
<br/>
<br/>

# Supported Hash-Algorithms
- __ADLER32__
    - BIT-LENGTH: `32`
- __ARIRANG__
    - BIT-LENGTH: `224` `256` `384` `512`
- __BLAKE2B__
    - BIT-LENGTH: `160` `256` `384` `512`
- __BLAKE2S__
    - BIT-LENGTH: `128` `160` `224` `256`
- __BLAKE3__
    - BIT-LENGTH: `256`
- __BLUEMIDNIGHTWISH__
    - BIT-LENGTH: `224` `256` `384` `512`
- __CHI__
    - BIT-LENGTH: `224` `256` `384` `512`
- __CRC-8__
    - BIT-LENGTH: `8`
    - VARIATIONS: `AES` `AUTOSAR` `BLUETOOTH` `CCITT` `CDMA2000` `DARC` `DVB-S2` `EBU` `GSM-A` `GSM-B` `HITAG` `I-432-1` `ICODE` `ITU` `LTE` `MAXIM` `MAXIM-DOWN` `MIFARE-MAD` `NRSC-5` `OPENSEAFTY` `ROHC` `SAE-J1850` `SMBUS` `TECH-3250` `WCDMA`
- __CRC-16__
    - BIT-LENGTH: `16`
    - VARIATIONS: `ACORN` `ARC` `AUG-CCITT` `AUTOSAR` `BLUETOOTH` `BUYPASS` `CCITT` `CCITT-FALSE` `CCITT-TRUE` `CDMA2000` `CMS` `DARC` `DDS110` `DECT-R` `DECT-X` `DNP` `EN-13757` `EPC` `EPC-C1G2` `GENIBUS` `GSM` `IBM` `IBM-3740` `IBM-SDLC` `ICODE` `IEC-61158-2` `ISO-HDLC` `ISO-IEC-14443-3-A` `ISO-IEC-14443-3-B` `KERMIT` `LHA` `LJ1200` `LTE` `M17` `MAXIM` `MAXIM-DOWN` `MCRF4XX` `MODBUS` `NRSC-5` `OPENSEAFTY-A` `OPENSEAFTY-B` `PROFIBUS` `RIELLO` `SPI-FUJITSU` `T10-DIF` `TELEDISK` `TMS37157` `UMTS` `USB` `V41LSB` `V41MSB` `VERIFONE` `X-25` `XMODEM` `ZMODEM`
- __CRC-24__
    - BIT-LENGTH: `24`
    - VARIATIONS: `BLE` `FLEXRAY-A` `FLEXRAY-B` `INTERLAKEN` `LTE-A` `LTE-B` `OPENPGP` `OS-9` `RADIX-64` `RTCM-104V3` `WDCMA`
- __CRC-32__
    - BIT-LENGTH: `32`
    - VARIATIONS: `AAL5` `ADCCP` `AIXM` `AUTOSAR` `B` `BASE91-C` `BASE91-D` `BZIP2` `C` `CASTAGNOLI` `CD-ROM-EDC` `CKSUM` `D` `DECT-B` `IEEE-802-3` `INTERLAKEN` `ISCSI` `ISO-HDLC` `JAMCRC` `MEF` `MPEG2` `NVME` `POSIX` `Q` `V42` `XFER` `XZ`
- __CRC-64__
    - BIT-LENGTH: `64`
    - VARIATIONS: `ECMA-182` `GO-ECMA` `GO-ISO` `ISO-3309` `MS` `NVME` `REDIS` `WE` `XZ`
- __ECHO__
    - BIT-LENGTH: `224` `256` `384` `512`
- __FNV1-32 / FNV1a-32__
    - BIT-LENGTH: `32`
- __FNV1-64 / FNV1a-64__
    - BIT-LENGTH: `64`
- __FUGUE__
    - BIT-LENGTH: `224` `256` `384` `512`
- __GOST / GOST-CRYPTO__
    - BIT-LENGTH: `256`
- __GROESTL__
    - BIT-LENGTH: `224` `256` `384` `512`
- __HAMSI__
    - BIT-LENGTH: `224` `256` `384` `512`
- __HAVAL-3 / HAVAL-4 / HAVAL-5__
    - BIT-LENGTH: `128` `160` `192` `224` `256`
- __JH__
    - BIT-LENGTH: `224` `256` `384` `512`
- __JOAAT__
    - BIT-LENGTH: `32`
- __KANGAROOTWELVE__
    - BIT-LENGTH: `128` `256`
- __KECCAK__
    - BIT-LENGTH: `224` `256` `384` `512`
- __KOMIHASH__
    - BIT-LENGTH: `128`
- __KUPYNA__
    - BIT-LENGTH: `256` `512`
- __LANE__
    - BIT-LENGTH: `224` `256` `384` `512`
- __LESAMNTA__
    - BIT-LENGTH: `224` `256` `384` `512`
- __LUFFA__
    - BIT-LENGTH: `224` `256` `384` `512`
- __MD2 / MD4 / MD5__
    - BIT-LENGTH: `128`
- __MD6__
    - BIT-LENGTH: `128` `160` `192` `224` `256` `384` `512`
- __MESHHASH2__
    - BIT-LENGTH: `128` `160` `192` `224` `256` `384` `512` `1024` `2048`
- __MURMUR3A__
    - BIT-LENGTH: `32`
- __MURMUR3C / MURMUR3F__
    - BIT-LENGTH: `128`
- __RIPEMD__
    - BIT-LENGTH: `128` `160` `256` `320`
- __SHA-1__
    - BIT-LENGTH: `160`
- __SHA-2__
    - BIT-LENGTH: `224` `256` `384` `512`
- __SHA-3__
    - BIT-LENGTH: `224` `256` `384` `512`
- __SHABAL__
    - BIT-LENGTH: `192` `224` `256` `384` `512`
- __SHAKE__
    - BIT-LENGTH: `128` `256`
- __SHAVITE3__
    - BIT-LENGTH: `224` `256` `384` `512`
- __SIMD__
    - BIT-LENGTH: `224` `256` `384` `512`
- __SKEIN__
    - BIT-LENGTH: `224` `256` `384` `512` `1024`
- __SM3__
    - BIT-LENGTH: `256`
- __SNEFRU__
    - BIT-LENGTH: `256`
- __STREEBOG / GOST-R34112012__
    - BIT-LENGTH: `256` `512`
- __SWIFFTX__
    - BIT-LENGTH: `224` `256` `384` `512`
- __TIGER / TIGER-2__
    - BIT-LENGTH: `128` `160` `192`
- __WHIRPOOL__
    - BIT-LENGTH: `512`
- __XXH__
    - BIT-LENGTH: `32` `64` `128`
#
<br/>
<br/>

# Supported Key Derivation Function (KDF)
- __ARGON2__
    - `Encrypt all versions and/or variants`
    - `Validate all versions and/or variants`
- __BCRYPT__
    - `Encrypt all versions and/or variants`
    - `Validate all versions and/or variants`
- __SCRYPT__
    - `Encrypt`
    - `Validate`
#
<br/>
<br/>

# Supported MAC-Algorithms
- __BLAKE2B__
    - BIT-LENGTH: `160` `256` `384` `512`
- __BLAKE2S__
    - BIT-LENGTH: `128` `160` `224` `256`
- __CMAC__
    - BIT-LENGTH: `Block-Length`
    - `support for all ciphers`
- __F9__
    - BIT-LENGTH: `Block-Length`
    - `support for all ciphers`
- __GMAC__
    - BIT-LENGTH: `Block-Length`
    - `support for all ciphers`
- __HMAC__
    - `hash`
- __KMAC__
    - BIT-LENGTH: `128` `128-XOF` `256` `256-XOF`
    - `variable output-length`
- __OMAC1__
    - BIT-LENGTH: `Block-Length`
    - `support for all ciphers`
- __PELICAN__
    - BIT-LENGTH: `128`
- __PMAC__
    - BIT-LENGTH: `Block-Length`
    - `support for all ciphers`
- __POLY1305__
    - BIT-LENGTH: `128`
- __XCBC__
    - BIT-LENGTH: `128`
    - `support for all ciphers`
#

[View NBSCrypto Source Code on GitHub](https://github.com/NickBrighten/NBSCrypto/)
