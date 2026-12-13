#!/usr/bin/env python3
"""Builds blocklist.bin for Haken from Phishing.Database (MIT, github.com/Phishing-Database/Phishing.Database).

Format (little endian): magic "HKBL", u32 version=1, u32 count, u32 reserved, u64 created (unix time),
then `count` strictly ascending u64: the first 8 bytes of SHA-256(lowercased host), read big endian.
Hosts are stored in their ASCII form and, for internationalized names, also in Unicode form, because the app
looks up both. The app checks a link's host and its parent domains down to the registrable domain.

Entries are dropped when they would flag legitimate sites:
- hosts that are public suffixes themselves (github.io, duckdns.org)
- hosts from allowlist.txt, and hosts under an allowlisted domain unless that domain is a public suffix
  (google.com covers sites.google.com; myshopify.com covers only itself, its customer shops stay listed)
- hosts whose registrable domain is an official brand domain (guard.txt); on "=" platforms (sharepoint.com)
  only the platform host itself, so phishing tenants stay listed
- whole popular platforms: the host is the registrable domain of a site in the popular list (Tranco top
  sites). Phishing pages under such a platform (evil.angelfire.com) stay on the list, and so do popular
  domains that look like a brand (googll.store). Every dropped popular domain is printed for review.
"www." is removed, so a listed www.example.com also matches example.com.

Usage: build_blocklist.py <domains.txt> <public_suffix_list.dat> <allowlist.txt> <guard.txt> <out.bin> [popular.txt]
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
    return 3 < len(h) < 254 and "." in h and h.isascii() and ".." not in h \
        and all(c.isalnum() or c in "-._" for c in h) and not h.startswith(("-", "."))

def unicode_form(h):
    """xn--pypal-4ve.com -> pаypal.com (the app looks up the Unicode form as well). Plain Punycode like the
    app's decoder, so IDNA2008 names with ß or ς work too (Python's "idna" codec is IDNA2003)."""
    if "xn--" not in h:
        return None
    try:
        return ".".join(l[4:].encode("ascii").decode("punycode").lower() if l.startswith("xn--") else l
                        for l in h.split("."))
    except Exception:
        return None

def edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def looks_like_brand(reg, brand_labels):
    """googll.store, paypa1.com: one or two letters away from an official brand name."""
    label = reg.split(".")[0]
    return len(label) >= 5 and any(label != b and len(b) >= 5 and abs(len(label) - len(b)) <= 2 and edit_distance(label, b) <= 2
               for b in brand_labels)

def read_set(path):
    if not path:
        return set()
    return {l.strip().lower() for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")}

def h64(name):
    return struct.unpack(">Q", hashlib.sha256(name.encode("utf-8")).digest()[:8])[0]

def main(src, psl_path, allow_path, guard_path, out, popular_path=None):
    psl = load_psl(psl_path)
    allow_raw, guard, popular = read_set(allow_path), read_set(guard_path), read_set(popular_path)
    allow = {a.lstrip("=") for a in allow_raw}
    exact_only = {a[1:] for a in allow_raw if a.startswith("=")}
    allow_owned = {a for a in allow_raw if not a.startswith("=") and suffix_len(a.split("."), psl) < len(a.split("."))}
    brand_labels = {g.split(".")[0] for g in guard}
    popular_dropped = []
    hashes = set()
    dropped = {"invalid": 0, "ip": 0, "public_suffix": 0, "allowlisted": 0, "guarded": 0, "popular": 0}
    for line in open(src, encoding="utf-8", errors="replace"):
        h = line.strip().lower().rstrip(".")
        if not h or h.startswith("#"):
            continue
        if h.startswith("www."):
            h = h[4:]
        if not valid_host(h):
            dropped["invalid"] += 1; continue
        if h.replace(".", "").isdigit():
            dropped["ip"] += 1; continue
        labels = h.split(".")
        if suffix_len(labels, psl) >= len(labels):
            dropped["public_suffix"] += 1; continue
        # Allowlisted: the host itself, or anything under an allowlisted domain whose subdomains belong to the
        # platform owner (sites.google.com). Not under public suffixes like myshopify.com or cloudfront.net, where
        # every customer has an own subdomain and phishing shops must stay listed.
        # The walk stops at the registrable domain, so it never crosses a public suffix (x.blob.core.windows.net
        # is not covered by windows.net).
        reg = registrable(h, psl)
        if h in allow or reg in allow_owned:
            dropped["allowlisted"] += 1; continue
        if (h in guard) if reg in exact_only else (reg in guard):
            dropped["guarded"] += 1; continue
        if h == reg and reg in popular and not looks_like_brand(reg, brand_labels):
            dropped["popular"] += 1; popular_dropped.append(reg); continue
        hashes.add(h64(h))
        u = unicode_form(h)
        if u:
            hashes.add(h64(u))
    data = sorted(hashes)
    with open(out, "wb") as f:
        f.write(b"HKBL" + struct.pack("<IIIQ", 1, len(data), 0, int(time.time())))
        f.write(struct.pack("<%dQ" % len(data), *data))
    print(f"{len(data)} entries, dropped {dropped}, {out}")
    print("popular domains not listed (review):", " ".join(sorted(popular_dropped)))

if __name__ == "__main__":
    if len(sys.argv) not in (6, 7):
        sys.exit(__doc__)
    main(*sys.argv[1:])
