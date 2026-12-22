#!/usr/bin/env python3
"""extract.py FILE OUT: finds the root filesystem in a vendor's firmware
download (a zip or tar, nested or not, or the bare image) and writes it to
OUT/squashfs, and an ext2 ramdisk beside it, if there is one, to
OUT/ramdisk."""
import gzip, io, struct, sys, tarfile, zipfile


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


src, out = sys.argv[1:]
found = False
for d in files(open(src, "rb").read()):
    for name, data in (("squashfs", squashfs(d)), ("ramdisk", ramdisk(d))):
        if data:
            open(f"{out}/{name}", "wb").write(data)
            found = found or name == "squashfs"
            print(name, len(data))
if not found:
    raise SystemExit("no squashfs found: the image may be encrypted, or use another filesystem")
