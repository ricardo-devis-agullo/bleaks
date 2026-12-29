#!/usr/bin/env python3
"""Archive parity check for sources/archive.

Builds a corpus of archives and compressed files that hold a fake AWS key in every
format betterleaks v2.0.3 recognises (plus name/content edge cases), scans it with the
oracle binary and with `bleaks.sources.archive.main` (the expand() dump), and compares
the paths of the pieces that contain the key, as multisets per top-level file.

    python3 sources/archive/parity.py [WORKDIR]

Needs: zstd, lz4, brotli, 7zz on PATH (cases whose tool is missing are skipped).
Keep the corpus small and shallow: no deep nesting or highly compressible bulk data.
"""
import bz2
import collections
import gzip
import io
import json
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
BLEAKS = os.path.abspath(os.path.join(HERE, "..", ".."))
ORACLE = os.environ.get("BLEAKS_ORACLE") or shutil.which("betterleaks") or "betterleaks"
SECRET = "AKIALALEMEL33243OLIA"
TEXT = ('package main\n\nimport "fmt"\n\nfunc main() {\n\t// a fake key for archive tests\n'
        '\tawsToken := "' + SECRET + '"\n\tfmt.Println(awsToken)\n}\n').encode()

# Formats bleaks cannot decode: the oracle reports them, bleaks warns and skips.
KNOWN_UNSUPPORTED = {"c.br", "bcj2.7z"}


def tool(*cmd, data):
    exe = shutil.which(cmd[0])
    if exe is None:
        return None
    return subprocess.run([exe, *cmd[1:]], input=data, capture_output=True, check=True).stdout


def zstd(d):
    return tool("zstd", "-q", "-c", data=d)


def lz4(d):
    return tool("lz4", "-q", "-c", data=d)


def brotli(d):
    return tool("brotli", "-c", data=d)


def lzip(d):
    raw = lzma.compress(d, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}])
    member = b"LZIP\x01\x10" + raw
    return member + struct.pack("<IQQ", zlib.crc32(d), len(d), len(member) + 20)


def crc32c(d):
    crc = 0xFFFFFFFF
    for b in d:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def snappy_frame(d):
    """Snappy framing with one compressed chunk per 64 KiB (literal-only blocks) and one
    uncompressed chunk at the end."""
    def masked(c):
        return ((((c >> 15) | (c << 17)) & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF

    out = bytearray(b"\xff\x06\x00\x00sNaPpY")
    half = len(d) // 2
    for kind, part in ((0, d[:half]), (1, d[half:])):
        if kind == 0:
            body = bytearray()
            n = len(part)
            while True:
                body.append((n & 0x7F) | (0x80 if n >= 0x80 else 0))
                n >>= 7
                if n == 0:
                    break
            for i in range(0, len(part), 60):
                lit = part[i:i + 60]
                body.append((len(lit) - 1) << 2)
                body += lit
        else:
            body = part
        payload = struct.pack("<I", masked(crc32c(part))) + bytes(body)
        out += bytes([kind]) + struct.pack("<I", len(payload))[:3] + payload
    return bytes(out)


def tar(entries, fmt=tarfile.USTAR_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as t:
        for e in entries:
            name, data = e[0], e[1]
            kind = e[2] if len(e) > 2 else "file"
            info = tarfile.TarInfo(name)
            info.mtime = 1700000000
            if kind == "file":
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = data.decode()
                t.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = data.decode()
                t.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                t.addfile(info)
    return buf.getvalue()


def zipb(entries, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=method) as z:
        for e in entries:
            name, data = e[0], e[1]
            kind = e[2] if len(e) > 2 else "file"
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = method
            if kind == "symlink":
                info.create_system = 3
                info.external_attr = (0o120777 << 16)
            elif kind == "dir":
                info.external_attr = (0o40755 << 16) | 0x10
            z.writestr(info, data)
    return buf.getvalue()


def sevenz(entries, workdir, *args):
    exe = shutil.which("7zz") or shutil.which("7z")
    if exe is None:
        return None
    src = os.path.join(workdir, "_7zsrc")
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(src)
    for name, data in entries:
        p = os.path.join(src, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
    out = os.path.join(workdir, "_out.7z")
    if os.path.exists(out):
        os.remove(out)
    subprocess.run([exe, "a", "-t7z", *args, out, "."], cwd=src, capture_output=True, check=True)
    data = open(out, "rb").read()
    shutil.rmtree(src)
    os.remove(out)
    return data


def build(corpus, workdir):
    files = {}
    s = [("s.txt", TEXT)]
    files["plain.txt"] = TEXT
    files["c.gz"] = gzip.compress(TEXT)
    files["c.txt.gz"] = gzip.compress(TEXT)
    files["c.bz2"] = bz2.compress(TEXT)
    files["c.xz"] = lzma.compress(TEXT)
    files["c.zst"] = zstd(TEXT)
    files["c.lz4"] = lz4(TEXT)
    files["c.lz"] = lzip(TEXT)
    files["c.sz"] = snappy_frame(TEXT)
    files["c.zz"] = zlib.compress(TEXT)
    files["c.br"] = brotli(TEXT)
    files["c.xz.delta"] = lzma.compress(TEXT, filters=[{"id": lzma.FILTER_DELTA, "dist": 2},
                                                       {"id": lzma.FILTER_LZMA2}])
    files["multi.gz"] = gzip.compress(TEXT) + gzip.compress(TEXT)
    files["multi.bz2"] = bz2.compress(TEXT) + bz2.compress(TEXT)
    files["multi.xz"] = lzma.compress(TEXT) + lzma.compress(TEXT)
    big = (TEXT + bytes(range(32, 127)) * 50 + b"\n") * 60
    files["big.bz2"] = bz2.compress(big)
    files["big.xz"] = lzma.compress(big)
    files["big.lz"] = lzip(big)
    files["big.lz4"] = lz4(big)
    files["big.zst"] = zstd(big)
    files["big.sz"] = snappy_frame(big)
    t = tar(s + [("dir/s2.txt", TEXT)])
    files["t.tar"] = t
    files["t_gnu.tar"] = tar([("g/" + "n" * 120 + ".txt", TEXT)], tarfile.GNU_FORMAT)
    files["t_pax.tar"] = tar([("p/" + "l" * 150 + ".txt", TEXT), ("ü/ñ.txt", TEXT)], tarfile.PAX_FORMAT)
    files["t.tar.gz"] = gzip.compress(t)
    files["t.tgz"] = gzip.compress(t)
    files["t.tar.bz2"] = bz2.compress(t)
    files["t.tar.xz"] = lzma.compress(t)
    files["t.tar.zst"] = zstd(t)
    files["t.tar.lz4"] = lz4(t)
    files["t.tar.lz"] = lzip(t)
    files["t.tar.sz"] = snappy_frame(t)
    files["t.tar.zz"] = zlib.compress(t)
    files["z.zip"] = zipb(s + [("dir/s2.txt", TEXT)])
    files["z_store.zip"] = zipb(s, zipfile.ZIP_STORED)
    files["z_bz2.zip"] = zipb(s, zipfile.ZIP_BZIP2)
    files["z_lzma.zip"] = zipb(s, zipfile.ZIP_LZMA)
    files["j.jar"] = zipb([("META-INF/x.properties", TEXT)])
    files["upper.ZIP"] = zipb(s)
    files["upper.TGZ"] = gzip.compress(t)
    files["t.7z"] = sevenz(s, workdir)
    many = s + [("d/a.txt", TEXT), ("d/e/b.exe", b"MZ" + TEXT * 20), ("empty.txt", b""), ("big.txt", big)]
    files["lzma.7z"] = sevenz(many, workdir, "-m0=LZMA")
    files["copy.7z"] = sevenz(many, workdir, "-m0=Copy")
    files["bzip2.7z"] = sevenz(many, workdir, "-m0=BZip2")
    files["deflate.7z"] = sevenz(many, workdir, "-m0=Deflate")
    files["bcj.7z"] = sevenz(many, workdir, "-mf=BCJ")
    files["delta.7z"] = sevenz(many, workdir, "-mf=Delta:4")
    files["nonsolid.7z"] = sevenz(many, workdir, "-ms=off", "-mhc=off")
    files["bcj2.7z"] = sevenz(many, workdir, "-mf=BCJ2")
    files["encrypted.7z"] = sevenz(many, workdir, "-pfake", "-mhe=off")
    files["c.xz.bcj"] = lzma.compress(TEXT, filters=[{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2}])
    inner_zip = zipb(s + [("c.gz", gzip.compress(TEXT))])
    inner_tgz = gzip.compress(tar([("deep.zip", inner_zip), ("s.txt", TEXT)]))
    files["nested.zip"] = zipb([("inner.tar.gz", inner_tgz), ("s.txt", TEXT)])
    files["nested_7z.tar"] = tar([("a.7z", sevenz(s, workdir) or b"")])
    # Shallow chains: the depth-2 run checks the limit without bomb-like nesting.
    chain = TEXT
    for i in range(4):
        chain = zipb([(f"l{i}.zip" if i else "s.txt", chain)])
    files["chain4.zip"] = chain
    files["gzchain3.gz"] = gzip.compress(gzip.compress(gzip.compress(TEXT)))
    files["noext_gz"] = gzip.compress(TEXT)
    files["noext_zip"] = zipb(s)
    files["noext_tar"] = t
    files["noext_xz"] = lzma.compress(TEXT)
    files["fake.gz"] = TEXT
    files["fake.zip"] = TEXT
    files["fake.tar.txt"] = TEXT
    files["fake.bz2"] = TEXT
    files["fake.xz"] = TEXT
    files["bzh.txt"] = b"BZh" + TEXT
    files["fd7z.txt"] = b"\xfd7zXZ\x00" + TEXT
    files["lzip.txt"] = b"LZIP" + TEXT
    files["gzmagic.txt"] = b"\x1f\x8b" + TEXT
    files["zlibish.txt"] = b"x\x9c" + TEXT
    files["pk.txt"] = b"PK\x03\x04" + TEXT
    files["dirs.zip"] = zipb([("d/", b"", "dir"), ("d/s.txt", TEXT), ("lnk", SECRET.encode(), "symlink")])
    files["links.tar"] = tar([("d", b"", "dir"), ("d/s.txt", TEXT), ("sl", b"d/s.txt", "symlink"),
                              ("hl", b"d/s.txt", "hardlink"), ("ff", b"", "fifo")])
    files["dots.tar"] = tar([("./a/s.txt", TEXT), ("a/../b/s.txt", TEXT), ("/abs/s.txt", TEXT),
                             ("../up/s.txt", TEXT), ("x//y/./s.txt", TEXT)])
    files["dots.zip"] = zipb([("./a/s.txt", TEXT), ("/abs/s.txt", TEXT), ("../up/s.txt", TEXT)])
    files["gz_in_zip.zip"] = zipb([("s.txt.gz", gzip.compress(TEXT)), ("x.tgz", gzip.compress(t))])
    files["mixed.tar"] = tar([("c.gz", gzip.compress(TEXT)), ("z.zip", zipb(s)), ("c.xz", lzma.compress(TEXT)),
                              ("c.bz2", bz2.compress(TEXT)), ("fake.zip", TEXT), ("fake.gz", TEXT)])
    full = gzip.compress(tar([("a.txt", TEXT), ("b.txt", bytes(range(256)) * 20)]))
    files["trunc.tar.gz"] = full[: len(full) * 2 // 3]
    fullz = zipb(s)
    files["trunc.zip"] = fullz[:-30]
    files["prefixed.zip"] = b"#!/bin/sh\nexit 0\n" + zipb(s)
    files["empty.gz"] = gzip.compress(b"")
    files["empty.tar"] = tar([])
    files["emptymember.zip"] = zipb([("e.txt", b""), ("s.txt", TEXT)])
    os.makedirs(corpus, exist_ok=True)
    skipped = []
    for name, data in files.items():
        if data is None:
            skipped.append(name)
            continue
        open(os.path.join(corpus, name), "wb").write(data)
    return sorted(n for n in files if files[n] is not None), skipped


def oracle_paths(workdir, depth):
    out = os.path.join(workdir, "oracle.json")
    subprocess.run([ORACLE, "fs", "corpus", "-o", out, "-s", f"--max-archive-depth={depth}"],
                   cwd=workdir, capture_output=True)
    doc = json.load(open(out))
    finds = doc["findings"] if isinstance(doc, dict) else doc
    return collections.Counter(f["location"]["path"] for f in finds if f["match"]["value"] == SECRET)


def bleaks_paths(workdir, names, dump, depth):
    env = dict(os.environ, ARCHIVE_GREP=SECRET, ARCHIVE_DEPTH=str(depth))
    t0 = time.time()
    r = subprocess.run([dump] + [os.path.join("corpus", n) for n in names], cwd=workdir, env=env,
                       capture_output=True, text=True)
    elapsed = time.time() - t0
    c = collections.Counter()
    warnings = []
    for line in r.stdout.splitlines():
        if line.startswith("warning: "):
            warnings.append(line)
        elif line:
            c[line] += 1
    return c, warnings, elapsed


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bleaks-archive-parity"
    shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir)
    dump = os.environ.get("ARCHIVE_DUMP")
    if not dump:
        dump = os.path.join(workdir, "dump")
        subprocess.run(["blood", "build", "--release", "bleaks.sources.archive.main", "-o", dump], cwd=BLEAKS,
                       check=True, capture_output=True)
    names, skipped = build(os.path.join(workdir, "corpus"), workdir)
    ok_all = True
    for depth in (8, 2, 1, 0):
        oc = oracle_paths(workdir, depth)
        bc, warnings, _ = bleaks_paths(workdir, names, dump, depth)
        print(f"== depth {depth}: oracle {sum(oc.values())} findings, bleaks {sum(bc.values())}")
        for n in names:
            top = "corpus/" + n
            o = collections.Counter({k: v for k, v in oc.items() if k == top or k.startswith(top + "!")})
            b = collections.Counter({k: v for k, v in bc.items() if k == top or k.startswith(top + "!")})
            if o == b:
                continue
            tag = "known-unsupported" if n in KNOWN_UNSUPPORTED else "MISMATCH"
            if tag == "MISMATCH":
                ok_all = False
            def short(c):
                return {k: v for k, v in sorted(c.items())}
            print(f"  {tag} {n}: oracle-only {short(o - b)} bleaks-only {short(b - o)}")
    if skipped:
        print("skipped (tool missing):", skipped)
    print("PASS" if ok_all else "FAIL")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
