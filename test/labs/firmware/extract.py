#!/usr/bin/env python3
"""extract.py FILE OUT: finds the root filesystem in a vendor's firmware
download (a zip or tar, nested or not, or the bare image) and writes it to
OUT/squashfs, and an ext2 ramdisk beside it, if there is one, to
OUT/ramdisk. A UBIFS root (DrayTek's) is written as OUT/rootfs.tar."""
import gzip, io, stat, struct, sys, tarfile, zipfile, zlib


def files(data):
    """The files in an archive, archives in it opened too; else the data."""
    if data[:4] == b"PK\x03\x04":
        z = zipfile.ZipFile(io.BytesIO(data))
        for n in z.namelist():
            yield from files(z.read(n))
    elif data[257:262] == b"ustar":
        t = tarfile.open(fileobj=io.BytesIO(data))
        for m in t:
            if m.isfile():
                yield from files(t.extractfile(m).read())
    else:
        yield data


def squashfs(d):
    # Each byte order's magic, and the one some vendors' LZMA builds use.
    for magic, e in ((b"hsqs", "<"), (b"shsq", "<"), (b"sqsh", ">"), (b"qshs", ">")):
        i = d.find(magic)
        while i >= 0:
            major = struct.unpack(e + "H", d[i + 28:i + 30])[0] if len(d) >= i + 96 else 0
            if major in (3, 4):  # not the magic by chance
                return d[i:]
            i = d.find(magic, i + 4)


def ramdisk(d):
    i = d.find(b"\x27\x05\x19\x56")  # U-Boot's image header
    while i >= 0:
        size, kind = struct.unpack(">I", d[i + 12:i + 16])[0], d[i + 30]
        body = d[i + 64:i + 64 + size]
        if kind == 3 and body[:2] == b"\x1f\x8b":
            return gzip.decompress(body)
        i = d.find(b"\x27\x05\x19\x56", i + 4)


def ubifs(d):
    """The files of the UBIFS in a UBI image, as a tar. The image is as
    mkfs.ubifs made it: every node is current, so the index isn't needed."""
    start = d.find(b"UBI#")
    if start < 0:
        return None
    peb = next((n for n in (0x20000, 0x40000, 0x80000, 0x10000) if d[start + n:start + n + 4] == b"UBI#"), 0)
    if not peb:
        return None
    inodes, blocks, names = {}, {}, {}
    for o in range(start, len(d) - peb + 1, peb):
        if d[o:o + 4] != b"UBI#":
            continue
        vid, data = struct.unpack(">II", d[o + 16:o + 24])
        if d[o + vid:o + vid + 4] != b"UBI!" or struct.unpack(">I", d[o + vid + 8:o + vid + 12])[0] != 0:
            continue
        at, end = o + data, o + peb
        while at + 24 <= end:
            if d[at:at + 4] != b"\x31\x18\x10\x06":
                at += 8
                continue
            size, kind = struct.unpack("<IB", d[at + 16:at + 21])
            n = d[at:at + size]
            ino, key = struct.unpack("<II", n[24:32]) if size >= 32 else (0, 0)
            if kind == 0:  # an inode; a symlink's target is in it
                length, = struct.unpack("<Q", n[48:56])
                mode, _, extra = struct.unpack("<III", n[104:116])
                inodes[ino] = (mode, length, n[160:160 + extra])
            elif kind == 1:  # a block of a file
                want, how = struct.unpack("<IH", n[40:46])
                body = n[48:]
                if how == 1:
                    import lzo
                    body = lzo.decompress(body, False, want)
                elif how == 2:
                    body = zlib.decompress(body, -15)
                blocks.setdefault(ino, {})[key & 0x1FFFFFFF] = body
            elif kind == 2:  # a name in a directory
                child, _, _, ln = struct.unpack("<QBBH", n[40:52])
                names.setdefault(ino, []).append((n[56:56 + ln].decode("latin-1"), child))
            at += max(8, (size + 7) & ~7)
    if 1 not in names:
        return None
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        def add(ino, where):
            for name, child in names.get(ino, []):
                mode, length, extra = inodes[child]
                m = tarfile.TarInfo(where + name)
                m.mode = mode & 0o7777
                if stat.S_ISDIR(mode):
                    m.type = tarfile.DIRTYPE
                    t.addfile(m)
                    add(child, where + name + "/")
                elif stat.S_ISLNK(mode):
                    m.type, m.linkname = tarfile.SYMTYPE, extra.decode("latin-1")
                    t.addfile(m)
                elif stat.S_ISREG(mode):
                    b = blocks.get(child, {})
                    whole = b"".join(b.get(i, b"").ljust(4096, b"\0") for i in range((length + 4095) // 4096))[:length]
                    m.size = length
                    t.addfile(m, io.BytesIO(whole))
        add(1, "")
    return buf.getvalue()


src, out = sys.argv[1:]
found = False
for d in files(open(src, "rb").read()):
    for name, data in (("squashfs", squashfs(d)), ("ramdisk", ramdisk(d)), ("rootfs.tar", ubifs(d))):
        if data:
            open(f"{out}/{name}", "wb").write(data)
            found = found or name != "ramdisk"
            print(name, len(data))
if not found:
    raise SystemExit("no squashfs or UBIFS found: the image may be encrypted, or use another filesystem")
