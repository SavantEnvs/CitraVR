#!/usr/bin/env python3
"""Regenerates the hand-built seeds under mayhem/fuzz-{cia,ncch,zstd}/testsuite.

Layouts follow the structs in src/core/file_sys/{cia_container,ticket,title_metadata,
ncch_container}.h and src/common/zstd_compression.h. Needs libzstd.so.1 (ctypes) only for
the compressed zstd/Z3DS samples. Run from the repo root: python3 mayhem/tools/make_seeds.py
"""
import ctypes, ctypes.util, os, struct

def align(x, a): return (x + a - 1) // a * a
def pad(b, n): return b + b"\0" * (n - len(b))
def out(target, name, data):
    d = f"mayhem/{target}/testsuite"; os.makedirs(d, exist_ok=True)
    open(f"{d}/{name}", "wb").write(data)

# ---- signed blobs (ticket / TMD) ----
SIG = {0x10004: 0x100, 0x10003: 0x200, 0x10005: 0x3C}
def signed(sig_type, body):
    s = SIG[sig_type]
    return pad(struct.pack(">I", sig_type) + b"\xAA" * s, align(s + 4, 0x40)) + body

def ticket(sig_type=0x10004):
    body = bytearray(0x164)
    body[0:0x40] = pad(b"Root-CA00000003-XS0000000c", 0x40)
    body[0x7C] = 1                                   # ticket version
    struct.pack_into(">Q", body, 0x9C, 0x0004000000123400)   # title id
    # content index: MainHeader + one IndexHeader (type 3) + one RightsField
    rights = struct.pack(">HH", 0, 0) + b"\x01" + b"\0" * 0x7F
    ih = struct.pack(">IIIIHH", 0x28, 1, len(rights), len(rights), 3, 0)
    total = 0x14 + len(ih) + len(rights)
    mh = struct.pack(">HHIIHHI", 1, 0x14, total, 0x14, 1, 0x14, 0)
    return signed(sig_type, bytes(body)) + mh + ih + rights

def tmd(sig_type=0x10004, contents=((0, 0x40),)):
    body = bytearray(0x9C4)
    body[0:0x40] = pad(b"Root-CA00000003-CP0000000b", 0x40)
    struct.pack_into(">Q", body, 0x4C, 0x0004000000123400)   # title id
    struct.pack_into(">H", body, 0x9E, len(contents))       # content_count
    struct.pack_into(">HH", body, 0xC4, 0, len(contents))   # contentinfo[0]
    chunks = b"".join(struct.pack(">IHHQ", i, i, 1, size) + b"\x55" * 0x20
                      for i, size in contents)
    return signed(sig_type, bytes(body)) + chunks

def smdh():
    s = bytearray(0x36C0)
    s[0:4] = b"SMDH"
    for lang in range(16):
        off = 8 + lang * 0x200
        s[off:off + 10] = "Fuzz".encode("utf-16-le") + b"\0\0"
        s[off + 0x80:off + 0x80 + 12] = "Fuzz LT".encode("utf-16-le")[:12]
    return bytes(s)

def cia(with_meta=True):
    tik, t = ticket(), tmd()
    content = b"\x11" * 0x40
    meta = (b"\0" * 0x400 + smdh()) if with_meta else b""
    hdr = bytearray(0x2020)
    struct.pack_into("<IHHIIIIQ", hdr, 0, 0x2020, 0, 0, 0, len(tik), len(t), len(meta), len(content))
    hdr[0x20] = 0x80                                  # content 0 present
    f = pad(bytes(hdr), align(0x2020, 0x40))          # cert chain size 0
    f = pad(f + tik, align(len(f) + len(tik), 0x40))
    f = pad(f + t, align(len(f) + len(t), 0x40))
    f = pad(f + content, align(len(f) + len(content), 0x40))
    return f + meta

# ---- NCCH / NCSD ----
def exefs(sections):
    h = bytearray(0x200); data = b""
    for i, (name, blob) in enumerate(sections):
        struct.pack_into("<8sII", h, i * 0x10, name, len(data), len(blob))
        data += pad(blob, align(len(blob), 0x200))
    return bytes(h) + data

def lzss_code(prefix):
    # 3DS backwards LZSS (read from the end): one control byte 0x1F = 3 literals then
    # 5 back-references of 18 bytes each, then the 8-byte footer; `prefix` stays uncompressed.
    region = b"\x00\xf0" * 5 + b"XYZ" + b"\x1f"
    top = len(region) + 8
    out_len = 3 + 5 * 18
    return prefix + region + struct.pack("<II", (8 << 24) | top, out_len - top)

def ncch(exheader=False, compressed=False, romfs=True):
    code = bytes(range(64))
    sections = [(b".code", lzss_code(code) if compressed else code), (b"icon", smdh()), (b"banner", b"CBMD" + b"\0" * 0x1C)]
    efs = exefs(sections)
    exh = b""
    if exheader:
        e = bytearray(0x800)
        e[0:8] = b"fuzzcode"
        e[0x0D] = 1 if compressed else 0                  # codeset flags: compressed .code
        struct.pack_into("<III", e, 0x10, 0x100000, len(code) // 0x1000 + 1, len(code))
        struct.pack_into("<Q", e, 0x200, 0x0004000000123400)  # arm11 local caps program id
        exh = bytes(e)
    off = align(0x200 + len(exh), 0x200)
    romfs_blob = b"IVFC" + struct.pack("<I", 0x10000) + b"\0" * (0x1000 - 8)
    exefs_unit = off // 0x200
    romfs_off = off + len(efs)
    total = romfs_off + (len(romfs_blob) if romfs else 0)
    h = bytearray(0x200)
    h[0x100:0x104] = b"NCCH"
    struct.pack_into("<I", h, 0x104, total // 0x200)
    struct.pack_into("<Q", h, 0x108, 0x0004000000123400)
    struct.pack_into("<Q", h, 0x118, 0x0004000000123400)
    h[0x150:0x160] = pad(b"CTR-P-FUZZ", 0x10)
    struct.pack_into("<I", h, 0x180, 0x400 if exheader else 0)
    h[0x18D] = 0x03                                   # data + executable
    h[0x18F] = 0x04                                   # NoCrypto
    struct.pack_into("<II", h, 0x1A0, exefs_unit, len(efs) // 0x200)
    if romfs:
        struct.pack_into("<II", h, 0x1B0, romfs_off // 0x200, len(romfs_blob) // 0x200)
    else:
        h[0x18F] |= 0x02
    f = pad(bytes(h) + exh, off) + efs
    return f + (romfs_blob if romfs else b"")

def ncsd(inner):
    h = bytearray(0x200)
    h[0x100:0x104] = b"NCSD"
    struct.pack_into("<I", h, 0x104, (0x400 + len(inner)) // 0x200)
    struct.pack_into("<II", h, 0x120, 2, len(inner) // 0x200)   # partition 0 at 0x400
    return pad(bytes(h), 0x400) + inner

# ---- zstd ----
def zstd_raw(data):
    # single-segment frame, 1-byte FCS, one raw block, no checksum
    assert len(data) < 256
    return b"\x28\xb5\x2f\xfd" + bytes([0x20, len(data)]) + \
        ((len(data) << 3) | 1).to_bytes(3, "little") + data

def zstd_rle(byte, n):
    return b"\x28\xb5\x2f\xfd" + bytes([0x20, n]) + ((n << 3) | 3).to_bytes(3, "little") + bytes([byte])

_z = ctypes.CDLL(ctypes.util.find_library("zstd") or "libzstd.so.1")
_z.ZSTD_compressBound.restype = ctypes.c_size_t
_z.ZSTD_compress.restype = ctypes.c_size_t
_z.ZSTD_compress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
def zstd(data, level=3):
    cap = _z.ZSTD_compressBound(ctypes.c_size_t(len(data)))
    buf = ctypes.create_string_buffer(cap)
    n = _z.ZSTD_compress(buf, cap, data, len(data), level)
    return buf.raw[:n]

def z3ds(underlying, magic=b"NCCH", metadata=True):
    frame = zstd(underlying)
    seek = struct.pack("<II", len(frame), len(underlying)) + struct.pack("<IB", 1, 0) + struct.pack("<I", 0x8F92EAB1)
    stream = frame + struct.pack("<II", 0x184D2A5E, len(seek)) + seek
    meta = b""
    if metadata:
        name, val = b"compressor", b"citrafuzz"
        meta = b"\x01" + struct.pack("<BBH", 1, len(name), len(val)) + name + val + b"\0" * 4
    hdr = b"Z3DS" + magic + struct.pack("<BBHIQQ", 1, 0, 0x20, len(meta), len(stream), len(underlying))
    return hdr + meta + stream

if __name__ == "__main__":
    out("fuzz-cia", "cia_full.cia", cia())
    out("fuzz-cia", "cia_nometa.cia", cia(with_meta=False))
    out("fuzz-cia", "ticket_rsa2048.tik", ticket())
    out("fuzz-cia", "ticket_ecdsa.tik", ticket(0x10005))
    out("fuzz-cia", "tmd_rsa2048.tmd", tmd(contents=((0, 0x40), (1, 0x200))))
    out("fuzz-cia", "tmd_rsa4096.tmd", tmd(0x10003))
    out("fuzz-cia", "icon.smdh", smdh())
    plain = ncch()
    out("fuzz-ncch", "ncch_exefs_romfs.cxi", plain)
    out("fuzz-ncch", "ncch_exheader_lzss.cxi", ncch(exheader=True, compressed=True, romfs=False))
    out("fuzz-ncch", "ncch_exheader.cxi", ncch(exheader=True))
    out("fuzz-ncch", "ncsd.cci", ncsd(plain))
    out("fuzz-ncch", "z3ds_ncch.zcxi", z3ds(plain))
    out("fuzz-zstd", "raw_block.zst", zstd_raw(b"citra zstd raw block seed\n"))
    out("fuzz-zstd", "rle_block.zst", zstd_rle(0x41, 200))
    out("fuzz-zstd", "compressed.zst", zstd(b"The quick brown fox jumps over the lazy dog. " * 40, 19))
    out("fuzz-zstd", "z3ds_ncch.zcxi", z3ds(plain))
    out("fuzz-cheat", "gateway.txt",
        b"[Infinite Health]\nD3000000 00000000\n00123456 000003E7\n*citra_enabled\n"
        b"{comment line}\n[Conditional Block]\nD3000000 08000000\n90100000 00000001\n"
        b"20100004 000000FF\nD0000000 00000000\nC0000000 00000003\n10100008 0000FFFF\nD1000000 00000000\nD2000000 00000000\n")
    out("fuzz-param", "sdl_button.txt", b"engine:sdl,port:0,guid:0300000000000000,button:1")
    out("fuzz-param", "escaped.txt", b"engine:keyboard,code:65,name:a$0b$1c$2d,deadzone:0.25")
    out("fuzz-path", "char_traversal.bin", b"\x03/saves/../data/./save00.bin\x00")
    out("fuzz-path", "wchar.bin", b"\x04" + "/dir/file.txt\0".encode("utf-16-le"))
    out("fuzz-path", "binary.bin", b"\x02" + struct.pack("<III", 1, 0x00040000, 0x00123400))
