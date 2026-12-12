#!/usr/bin/env python3
"""Builds blocklist.bin for Haken from Phishing.Database (MIT, github.com/Phishing-Database/Phishing.Database).

Format (little endian): magic "HKBL", u32 version=1, u32 count, u32 reserved, u64 created (unix time),
then `count` sorted u64: the first 8 bytes of SHA-256(lowercased ASCII host), read big endian.
The app looks up a link's host and its parent domains down to the registrable domain.

Entries are dropped when they would flag well-known sites: hosts that are public suffixes themselves, and hosts
whose registrable domain is on allowlist.txt (big platforms, link shorteners, official brand domains).

Usage: build_blocklist.py <phishing-domains-ACTIVE.txt> <public_suffix_list.dat> <allowlist.txt> <out.bin>
"""
import hashlib, struct, sys, time

def load_psl(path):
    rules, wild, exc = set(), set(), set()
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        r = line.split()[0].lower()
        if r.startswith("!"): exc.add(r[1:])
        elif r.startswith("*."): wild.add(r[2:])
        else: rules.add(r)
    return rules, wild, exc

def suffix_len(labels, psl):
    rules, wild, exc = psl
    n, best = len(labels), 1
    for i in range(1, n + 1):
        s = ".".join(labels[n - i:])
        if s in exc: return i - 1
        if s in rules: best = max(best, i)
        if i >= 2 and ".".join(labels[n - i + 1:]) in wild: best = max(best, i)
    return best

def registrable(host, psl):
    labels = host.split(".")
    n = suffix_len(labels, psl) + 1
    return ".".join(labels[-n:]) if len(labels) >= n else host

def valid_host(h):
    return 3 < len(h) < 254 and "." in h and all(c.isalnum() or c in "-." for c in h) and h.isascii() \
        and not h.startswith(("-", ".")) and ".." not in h

def main(src, psl_path, allow_path, out):
    psl = load_psl(psl_path)
    allow = {l.strip().lower() for l in open(allow_path, encoding="utf-8") if l.strip() and not l.startswith("#")}
    hashes, dropped = set(), {"invalid": 0, "public_suffix": 0, "allowlisted": 0}
    for line in open(src, encoding="utf-8", errors="replace"):
        h = line.strip().lower().rstrip(".")
        if not h or h.startswith("#"):
            continue
        if not valid_host(h) or h.replace(".", "").isdigit():
            dropped["invalid"] += 1; continue
        labels = h.split(".")
        if suffix_len(labels, psl) >= len(labels):
            dropped["public_suffix"] += 1; continue
        if registrable(h, psl) in allow:
            dropped["allowlisted"] += 1; continue
        hashes.add(struct.unpack(">Q", hashlib.sha256(h.encode("ascii")).digest()[:8])[0])
    data = sorted(hashes)
    with open(out, "wb") as f:
        f.write(b"HKBL" + struct.pack("<IIIQ", 1, len(data), 0, int(time.time())))
        f.write(struct.pack("<%dQ" % len(data), *data))
    print(f"{len(data)} entries, dropped {dropped}, {out}")

if __name__ == "__main__":
    main(*sys.argv[1:5])
