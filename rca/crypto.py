"""Crypto artifact extraction: what cipher does this encryptor use?

Purely byte/string level - key blobs, cipher constants, provider names and
CryptoAPI/CNG usage. The goal is to answer the responder question "is this
RSA+AES hybrid, ChaCha, or OS crypto?" without running anything.
"""

from __future__ import annotations

import re
import struct

# PEM / certificate-style key blocks
RE_PEM = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]{2,40}?)-----\r?\n?[A-Za-z0-9+/=\r\n]{24,}"
    rb"-----END \1-----")
# Microsoft XML RSA public key (CryptoAPI / .NET)
RE_XML_RSA = re.compile(rb"<RSAKeyValue>.*?</RSAKeyValue>", re.S)
# CryptoAPI PUBLICKEYBLOB header followed by RSA1/RSA2 magic
RE_CAPI_PUBKEY = re.compile(
    rb"\x06\x02\x00\x00(?:\x00\xa4\x00\x00|\x00\x24\x00\x00)RSA([12])")
# standalone RSA magic words (some custom containers)
RE_RSA_MAGIC = re.compile(rb"RSA([12])")

AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
CHACHA_CONST = b"expand 32-byte k"
SHA256_H0 = bytes.fromhex("67e6096a")          # 0x6a09e667 little-endian
SHA1_H0 = bytes.fromhex("01234567")            # 0x67452301 little-endian
MD5_H0 = bytes.fromhex("01234567")

PROVIDER_STRINGS = [
    (b"Microsoft Enhanced RSA and AES Cryptographic Provider",
     "Windows CryptoAPI RSA/AES provider", "high"),
    (b"Microsoft AES Cryptographic Provider", "Windows CNG AES provider", "high"),
    (b"Microsoft Software Key Storage Provider", "Windows CNG key storage", "medium"),
    (b"RSAENH", "legacy RSA enhanced provider", "high"),
    (b"BCryptEncrypt", "CNG BCryptEncrypt API", "high"),
    (b"NCryptEncrypt", "CNG NCryptEncrypt API", "high"),
    (b"CryptEncrypt", "CryptoAPI CryptEncrypt API", "high"),
    (b"CryptImportPublicKeyInfo", "CryptoAPI public-key import", "high"),
    (b"CryptImportKey", "CryptoAPI key import", "medium"),
    (b"CryptGenKey", "CryptoAPI key generation", "medium"),
    (b"CryptAcquireContext", "CryptoAPI context acquisition", "medium"),
    (b"AES-256", "AES-256 mention", "medium"),
    (b"AES-128", "AES-128 mention", "medium"),
    (b"ChaCha20", "ChaCha20 mention", "high"),
    (b"ChaCha", "ChaCha mention", "medium"),
    (b"Salsa20", "Salsa20 mention", "high"),
    (b"Curve25519", "Curve25519 mention", "medium"),
    (b"X25519", "X25519 mention", "medium"),
    (b"EVP_EncryptInit", "OpenSSL EVP encrypt API", "high"),
    (b"EVP_PKEY_encrypt", "OpenSSL public-key encryption", "high"),
    (b"wolfSSL", "wolfSSL library", "medium"),
    (b"mbed TLS", "mbed TLS library", "medium"),
    (b"Crypto++", "Crypto++ library", "medium"),
    (b"libsodium", "libsodium library", "medium"),
    (b"RsaPublicEncrypt", "custom RSA wrapper", "medium"),
    (b"public_encrypt", "RSA public_encrypt call", "medium"),
]

CIPHER_IMPORTS = {
    "cryptencrypt": ("CryptoAPI CryptEncrypt", "medium"),
    "bcryptencrypt": ("CNG BCryptEncrypt", "high"),
    "ncryptencrypt": ("CNG NCryptEncrypt", "high"),
    "cryptimportpublickeyinfo": ("CryptoAPI public-key import", "high"),
    "cryptencryptmessage": ("CryptoAPI message encryption", "high"),
    "evp_encryptupdate": ("OpenSSL EVP encryption", "high"),
    "rsapublicencrypt": ("custom RSA public encrypt", "high"),
}


def _find(data: bytes, needle: bytes):
    idx = data.find(needle)
    return idx if idx >= 0 else None


def analyze_crypto(data: bytes, ascii_strings=None, imports=None) -> dict:
    """Extract cipher hints and key material from a sample."""
    artifacts = []
    ciphers = []
    key_sizes = []
    uses_os_crypto = False

    def note_cipher(name, evidence, confidence):
        for c in ciphers:
            if c["cipher"] == name:
                if evidence not in c["evidence"]:
                    c["evidence"].append(evidence)
                return
        ciphers.append({"cipher": name, "confidence": confidence,
                        "evidence": [evidence]})

    # --- key material ------------------------------------------------------ #
    for m in RE_PEM.finditer(data):
        kind = m.group(1).decode("ascii", "replace")
        if b"CERTIFICATE" in m.group(1):
            continue
        artifacts.append({
            "type": "PEM block (%s)" % kind,
            "offset": m.start(),
            "size": m.end() - m.start(),
            "preview": m.group(0)[:120].decode("latin-1", "replace"),
            "severity": "high" if b"PRIVATE" in m.group(1) else "medium",
        })
        if b"PRIVATE" not in m.group(1):
            note_cipher("RSA/ECC public key present",
                        "PEM %s block at %s" % (kind, hex(m.start())),
                        "high")

    for m in RE_XML_RSA.finditer(data):
        arts_offset = m.start()
        artifacts.append({
            "type": "XML RSA key blob (RSAKeyValue)",
            "offset": arts_offset,
            "size": m.end() - m.start(),
            "preview": m.group(0)[:160].decode("latin-1", "replace"),
            "severity": "medium",
        })
        note_cipher("RSA public key present",
                    "XML RSAKeyValue blob at %s" % hex(arts_offset), "high")

    for m in RE_CAPI_PUBKEY.finditer(data):
        version = m.group(1).decode()
        # RSAPUBKEY: magic(4) bitlen(4) pubexp(4)
        bitlen_off = m.end()
        bitlen = 0
        if bitlen_off + 4 <= len(data):
            bitlen = struct.unpack_from("<I", data, bitlen_off)[0]
        if 512 <= bitlen <= 16384:
            key_sizes.append(bitlen)
        artifacts.append({
            "type": "CryptoAPI %s key blob (RSA %s-bit)"
                    % ("public" if version == "1" else "private",
                       bitlen or "?"),
            "offset": m.start(),
            "size": 40,
            "preview": "bType=PUBLICKEYBLOB aiKeyAlg=RSA magic=RSA%s bitlen=%s"
                       % (version, bitlen or "?"),
            "severity": "high" if version == "2" else "medium",
        })
        note_cipher("RSA via Windows CryptoAPI",
                    "CAPI %s blob at %s" % ("RSA1" if version == "1" else "RSA2",
                                            hex(m.start())), "high")

    # --- cipher constants -------------------------------------------------- #
    off = _find(data, AES_SBOX)
    if off is not None:
        note_cipher("AES", "AES S-box constant at %s" % hex(off), "high")
    off = _find(data, CHACHA_CONST)
    if off is not None:
        note_cipher("ChaCha20/Salsa20", "'expand 32-byte k' at %s" % hex(off),
                    "high")
    if _find(data, SHA256_H0) is not None:
        note_cipher("SHA-256 (hashing/victim-id)",
                    "SHA-256 H0 constant present", "low")
    if _find(data, SHA1_H0) is not None:
        note_cipher("SHA-1/MD5 (hashing)",
                    "SHA-1/MD5 H0 constant present", "low")

    # --- provider / API strings ------------------------------------------- #
    ascii_blob = data[:4 << 20]
    blob_lo = ascii_blob.lower()
    for needle, label, conf in PROVIDER_STRINGS:
        idx = blob_lo.find(needle.lower())
        if idx >= 0:
            note_cipher(label, "string at %s" % hex(idx), conf)
            if needle.startswith(b"Crypt") or needle.startswith(b"BCrypt") \
                    or needle.startswith(b"NCrypt"):
                uses_os_crypto = True

    # --- imports ----------------------------------------------------------- #
    for entry in imports or []:
        for fn in entry.get("functions") or []:
            name = (fn.get("name") or "").lower()
            if name in CIPHER_IMPORTS:
                label, conf = CIPHER_IMPORTS[name]
                note_cipher(label, "import %s!%s" % (entry.get("dll"), fn.get("name")),
                            conf)
                uses_os_crypto = True

    # --- verdict ----------------------------------------------------------- #
    names = {c["cipher"] for c in ciphers}
    has_public_key = any("public key" in n or "RSA" in n or "RSA/ECC" in n
                         for n in names)
    has_sym = any(s in " ".join(names).lower() for s in
                  ("aes", "chacha", "salsa", "cryptencrypt", "bcrypt",
                   "evp", "openssl"))
    if has_public_key and has_sym:
        verdict = "hybrid encryption (asymmetric key wrap + symmetric bulk cipher)"
    elif has_public_key:
        verdict = "public-key cryptography present (asymmetric)"
    elif has_sym:
        verdict = "symmetric encryption detected"
    elif uses_os_crypto:
        verdict = "uses Windows OS cryptography (CryptoAPI/CNG)"
    else:
        verdict = "no crypto artifacts visible (packed, non-PE, or custom scheme)"

    ciphers.sort(key=lambda c: ({"high": 0, "medium": 1, "low": 2}[c["confidence"]],
                                c["cipher"]))
    return {
        "verdict": verdict,
        "cipher_hints": ciphers,
        "key_material": artifacts[:20],
        "key_sizes": sorted(set(key_sizes)),
        "uses_os_crypto": uses_os_crypto,
    }
