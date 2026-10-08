#!/usr/bin/env python3
"""Build a synthetic ransomware crime scene for ransomware_case_analysis.

Pure stdlib, no target execution. Produces testdata/scene/ containing:

  encryptor.exe          fake PE (imports advapi32 CryptEncrypt ...), overlay
                         carries LockBit-style strings, an embedded note
                         template, a CAPI public-key blob and AES constants
  READ_ME.txt            standalone ransom note (onion, BTC, victim id, Tox)
  report.pdf.lockbit     fully encrypted victim
  budget.xlsx.lockbit    fully encrypted victim
  photo.jpg.lockbit      fully encrypted victim
  subdir/backup.sql.lockbit   victim in a nested directory (-r test)
  partial.docx           intact header + encrypted tail (partial-encryption)
  archive.zip            untouched original (control file)
  invoice.txt            untouched original (control file)
  notes.docx             untouched original (control file)
"""
import hashlib
import io
import os
import struct
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "testdata", "scene")


def w(name, data):
    path = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    print("%-30s %8d bytes" % (name, len(data)))
    return path


def ciphertext(seed: str, size: int = 32 * 1024) -> bytes:
    """Deterministic high-entropy stream standing in for encrypted content."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(b"%s|%d" % (seed.encode(), counter)).digest()
        counter += 1
    return bytes(out[:size])


# --------------------------------------------------------------------------- #
# Minimal 32-bit PE with a real import table (advapi32 + kernel32)
# --------------------------------------------------------------------------- #
def mini_pe(overlay: bytes) -> bytes:
    RDATA_VA = 0x2000
    RDATA_RAW = 0x400
    rva = lambda o: RDATA_VA + o            # noqa: E731

    def hint_name(off, name):
        return struct.pack("<H", 0) + name.encode("ascii") + b"\x00"

    # ---- .rdata content (imports) ---------------------------------------- #
    rdata = bytearray(0x200)

    def put(off, blob):
        rdata[off:off + len(blob)] = blob

    # hint/name table
    put(0xC0, hint_name(0, "CryptAcquireContextW"))
    put(0xD8, hint_name(0, "CryptEncrypt"))
    put(0xE8, hint_name(0, "CreateFileW"))
    put(0xF6, hint_name(0, "WriteFile"))
    # dll names
    put(0xA0, b"advapi32.dll\x00")
    put(0xB0, b"kernel32.dll\x00")
    # ILT / IAT (entry + null per dll)
    adv_ilt = struct.pack("<III", rva(0xC0), rva(0xD8), 0)
    k32_ilt = struct.pack("<III", rva(0xE8), rva(0xF6), 0)
    put(0x40, adv_ilt)
    put(0x58, adv_ilt)
    put(0x70, k32_ilt)
    put(0x88, k32_ilt)
    # import descriptors
    put(0x00, struct.pack("<IIIII", rva(0x40), 0, 0, rva(0xA0), rva(0x58)))
    put(0x14, struct.pack("<IIIII", rva(0x70), 0, 0, rva(0xB0), rva(0x88)))
    # 0x28..0x3C stays zero (null descriptor)

    # ---- .text content ---------------------------------------------------- #
    text = bytearray(0x200)
    text[0:6] = b"\xB8\x01\x00\x00\x00\xC3"     # mov eax,1 ; ret
    for i in range(6, 0x200):
        text[i] = 0x90                            # nop fill

    # ---- headers ----------------------------------------------------------- #
    pe_off = 0x80
    headers = bytearray(pe_off)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, pe_off)

    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0x60000000, 0, 0, 0xE0, 0x0102)

    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)                 # PE32 magic
    struct.pack_into("<I", opt, 16, 0x1000)                # entry point
    struct.pack_into("<I", opt, 20, 0x1000)                # base of code
    struct.pack_into("<I", opt, 24, 0x2000)                # base of data
    struct.pack_into("<I", opt, 28, 0x00400000)            # image base
    struct.pack_into("<I", opt, 32, 0x1000)                # section align
    struct.pack_into("<I", opt, 36, 0x200)                 # file align
    struct.pack_into("<HH", opt, 40, 4, 0)                 # os version
    struct.pack_into("<HH", opt, 48, 4, 0)                 # subsystem version
    struct.pack_into("<I", opt, 56, 0x3000)                # size of image
    struct.pack_into("<I", opt, 60, 0x200)                 # size of headers
    struct.pack_into("<H", opt, 68, 3)                     # subsystem = console
    struct.pack_into("<I", opt, 72, 0x100000)              # stack reserve
    struct.pack_into("<I", opt, 76, 0x1000)                # stack commit
    struct.pack_into("<I", opt, 80, 0x100000)              # heap reserve
    struct.pack_into("<I", opt, 84, 0x1000)                # heap commit
    struct.pack_into("<I", opt, 92, 16)                    # number of dirs
    # import directory (index 1)
    struct.pack_into("<II", opt, 96 + 8, RDATA_VA, 0x3C)

    sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x100,
                           0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", 0x200,
                            0x2000, 0x200, RDATA_RAW, 0, 0, 0, 0, 0x40000040)

    headers += b"PE\x00\x00" + coff + bytes(opt) + sec_text + sec_rdata
    headers += b"\x00" * (0x200 - len(headers))

    blob = bytes(headers) + bytes(text) + bytes(rdata) + overlay
    # sanity: the builder must keep file offsets aligned as declared
    assert len(headers) == 0x200
    assert len(text) == 0x200
    assert len(rdata) == 0x200
    return blob


# --------------------------------------------------------------------------- #
# Encryptor overlay: strings, embedded note template, crypto artifacts
# --------------------------------------------------------------------------- #
NOTE_TEMPLATE = (
    "=== LockBit 2.0 ===\r\n"
    "Your files have been encrypted!\r\n"
    "All your files have been encrypted with AES-256 and RSA-2048.\r\n"
    "Do not rename, do not modify, do not touch the encrypted files.\r\n"
    "How to recover your files: contact us before the deadline expires.\r\n"
    "Personal ID: 0x7A3F9C2B1E\r\n"
    "If you do not contact us the price will double and your data will be "
    "published on our leak site. We have downloaded your documents, photos "
    "and databases. To buy decryption contact us via the Tor link below.\r\n"
    "Install Tor Browser and open the payment page to restore your files.\r\n"
)

AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
CAPI_PUBKEY = (b"\x06\x02\x00\x00\x00\xa4\x00\x00" + b"RSA1"
               + struct.pack("<II", 2048, 65537) + b"\x00" * 40)
PEM_PUBKEY = (b"-----BEGIN PUBLIC KEY-----\n"
              b"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ\n"
              b"-----END PUBLIC KEY-----\n")

OVERLAY = b"".join([
    b"\x00" * 16,
    b"LockBit 2.0\x00",
    b"lockbitsupp@proton.me\x00",
    b"Your files have been encrypted!\x00",
    b"vssadmin delete shadows /all /quiet\x00",
    b"bcdedit /set {default} recoveryenabled no\x00",
    b"wmic shadowcopy delete\x00",
    b"Set-MpPreference -DisableRealtimeMonitoring $true\x00",
    b"sc stop WinDefend\x00",
    b"cmd.exe /c rd /s /q C:\\Projects\x00",
    b"net stop windowsdefender\x00",
    b"http://lockbit5x7p2mltx.onion/download?id=abc123\x00",
    NOTE_TEMPLATE.encode("ascii"),
    CAPI_PUBKEY,
    AES_SBOX,
    PEM_PUBKEY,
    b"\x00" * 8,
])


# --------------------------------------------------------------------------- #
# Ransom note
# --------------------------------------------------------------------------- #
TOX_ID = "".join("ABCDEFGHJKLMNPQRSTUVWXYZ234567"[i % 30] for i in range(76))
NOTE = """\
::: LockBit 2.0 :::

Your files have been encrypted!

All your files have been encrypted with AES-256 + RSA-2048 military grade
encryption. Do not rename, do not modify, do not touch the encrypted files -
any change makes decryption impossible.

Personal ID: 0x7A3F9C2B1E

How to recover your files:
  1. Install Tor Browser
  2. Open http://lockbit5x7p2mltx.onion/ and paste your Personal ID
  3. Contact us: lockbitsupport@protonmail.com
  4. Pay the decryption price of 0.5 BTC (price: 3000 USD)

  BTC wallet: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
  Tox ID: %s

Deadline: 72 hours. Price will double after the deadline and your documents
photos databases will be published on our leak site (double extortion).

Do not modify this file. Contact us to buy decryption.
""" % TOX_ID

INVOICE = """\
Quarterly invoice summary

Invoice number: INV-2026-0412
Total due: R 14,250.00
Payment terms: 30 days from date of issue.
Please contact accounts@example-corp.test for any queries.
"""

# intact zip-like header (low entropy) followed by an encrypted tail: the
# entropy ramp must show a clear readable-head / ciphertext-tail split
PARTIAL = (b"PK\x03\x04\x14\x00\x06\x00\x08\x00"
           + b"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\n"
           + (b"<w:p><w:r><w:t>quarterly figures and notes</w:t></w:r></w:p>\n" * 130)
           + ciphertext("partial-docx", 40 * 1024))


def make_zip(name_in_zip, text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name_in_zip, text)
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Emit the scene
# --------------------------------------------------------------------------- #
def build():
    print("writing synthetic crime scene to %s" % OUT)
    w("encryptor.exe", mini_pe(OVERLAY))
    w("READ_ME.txt", NOTE.encode("utf-8"))
    w("report.pdf.lockbit", ciphertext("report.pdf"))
    w("budget.xlsx.lockbit", ciphertext("budget.xlsx"))
    w("photo.jpg.lockbit", ciphertext("photo.jpg", 48 * 1024))
    w(os.path.join("subdir", "backup.sql.lockbit"), ciphertext("backup.sql"))
    w("partial.docx", PARTIAL)
    w("archive.zip", make_zip("records/2026.csv", "id,amount\n1,100\n2,250\n"))
    w("invoice.txt", INVOICE.encode("utf-8"))
    w("notes.docx", make_zip("word/document.xml",
                             "<?xml version='1.0'?><w:document/>"))
    print("done - run: python ransomware_case_analysis.py testdata/scene -r")


if __name__ == "__main__":
    build()
