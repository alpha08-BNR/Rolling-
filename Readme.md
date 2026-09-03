<div align="center">

# Rolling Key, Key Chain & Key Stretching Engine
### High-Performance Native Cryptographic Derivation using Windows CNG (Cryptography Next Generation)

[![C++](https://img.shields.io/badge/Language-C%2B%2B-00599C?style=flat&logo=c%2B%2B&logoColor=white)](https://isocpp.org/)
[![Windows API](https://img.shields.io/badge/Platform-Windows%20CNG-0078D6?style=flat&logo=windows&logoColor=white)](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-portal)
[![Security](https://img.shields.io/badge/Memory-Zeroization-success?style=flat)]()

</div>

---

## Overview

A lightweight, zero-dependency native cryptographic implementation built directly on top of the **Windows CNG (Cryptography Next Generation)** API (`bcrypt.lib`). This repository implements core cryptographic primitives designed for rolling keys, key chaining, and iterative key stretching using native system calls without relying on heavy third-party cryptographic frameworks like OpenSSL.

---

## Core Features

- **Native Windows CNG Integration:** Direct utilization of kernel-backed cryptographic primitives (`BCryptOpenAlgorithmProvider`, `BCryptHashData`, `BCryptEncrypt`) for maximum execution speed and minimal footprint.
- **Iterative Key Stretching (`hash808`):** Implements a high-iteration hash chain (808 rounds of SHA-256) designed to artificially increase the computational cost of key derivation, thwarting brute-force attacks.
- **Rolling Key / Key Chain Mechanism:** Continuously evolves cryptographic material through recursive hashing, ensuring session keys or state keys mutate deterministically.
- **Secure Memory Sanitization:** Uses `SecureZeroMemory` extensively across vector buffers and intermediate states to protect sensitive key material from lingering in RAM dumps.
- **Hardware-backed Randomness & Encryption:** Integrates hardware RNG (`BCRYPT_RNG_ALGORITHM`) with AES-256-CBC encryption and automatic block padding.

---

## Architecture & Primitives

