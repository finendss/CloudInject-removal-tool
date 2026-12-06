#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import struct

UTF8_FLAG = 0x100
START_ELEMENT = 0x0102


def parse_string_pool(buf, pos):
    ctype, hsz, size = struct.unpack_from("<HHI", buf, pos)
    if ctype != 0x0001:
        raise ValueError("not a string pool at %d" % pos)
    strcount, stylecount, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", buf, pos + 8)
    utf8 = bool(flags & UTF8_FLAG)
    offsets = []
    for i in range(strcount):
        offsets.append(struct.unpack_from("<I", buf, pos + hsz + 4 * i)[0])
    base = pos + strings_start
    out = []
    for off in offsets:
        p = base + off
        if utf8:
            p += 1 if buf[p] < 0x80 else 2
            n = buf[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | buf[p + 1]
                p += 2
            else:
                p += 1
            out.append(buf[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", buf, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                p += 2
            out.append(buf[p:p + n * 2].decode("utf-16-le", "replace"))
    return out, utf8


def iter_chunks(buf):
    pos = 8
    while pos + 8 <= len(buf):
        ctype, hsz, size = struct.unpack_from("<HHI", buf, pos)
        if size <= 0:
            break
        yield pos, ctype, hsz, size
        pos += size


def dump_manifest(buf):
    strs, _ = parse_string_pool(buf, 8)
    depth = 0
    for pos, ctype, hsz, size in iter_chunks(buf):
        if ctype != START_ELEMENT:
            continue
        ns, name = struct.unpack_from("<II", buf, pos + 16)
        a_start, a_size, a_count = struct.unpack_from("<HHH", buf, pos + 24)
        line = "  " * depth + "<" + strs[name] + ">"
        attrs = []
        ap = pos + 16 + a_start
        for i in range(a_count):
            a_ns, a_name, a_raw = struct.unpack_from("<III", buf, ap + i * 20)
            val = strs[a_raw] if a_raw != 0xFFFFFFFF and a_raw < len(strs) else ""
            attrs.append("%s=%r" % (strs[a_name], val))
        if attrs:
            line += "  " + " ".join(attrs)
        print(line)
        depth += 1


def _attr_indices(buf, pos, want_elem, want_attr):
    strs, _ = parse_string_pool(buf, 8)
    for p, ctype, hsz, size in iter_chunks(buf):
        if ctype != START_ELEMENT:
            continue
        _, name = struct.unpack_from("<II", buf, p + 16)
        if strs[name] != want_elem:
            continue
        a_start, a_size, a_count = struct.unpack_from("<HHH", buf, p + 24)
        hits = []
        for i in range(a_count):
            ap = p + 16 + a_start + i * 20
            a_ns, a_name, a_raw = struct.unpack_from("<III", buf, ap)
            if strs[a_name] != want_attr:
                continue
            val = strs[a_raw] if a_raw != 0xFFFFFFFF and a_raw < len(strs) else ""
            hits.append((i, val))
        return p, hits, a_start, a_count
    return None, [], 16, 0


def delete_attr(buf, elem, attr, predicate=None, dry_run=False):
    removed = []
    while True:
        p, hits, a_start, a_count = _attr_indices(buf, 0, elem, attr)
        target = None
        for idx, val in hits:
            if predicate is None or predicate(val):
                target = (idx, val)
                break
        if target is None:
            return buf, removed
        idx, val = target
        if dry_run:
            removed.append(val)
            return buf, removed
        cut = p + 16 + a_start + idx * 20
        new = bytearray(buf[:cut]) + buf[cut + 20:]
        struct.pack_into("<I", new, p + 4, struct.unpack_from("<I", buf, p + 4)[0] - 20)
        struct.pack_into("<H", new, p + 28, a_count - 1)
        struct.pack_into("<I", new, 4, struct.unpack_from("<I", buf, 4)[0] - 20)
        buf = bytes(new)
        removed.append(val)


def list_attrs(buf, elem):
    strs, _ = parse_string_pool(buf, 8)
    res = []
    for p, ctype, hsz, size in iter_chunks(buf):
        if ctype != START_ELEMENT:
            continue
        _, name = struct.unpack_from("<II", buf, p + 16)
        if strs[name] != elem:
            continue
        a_start, a_size, a_count = struct.unpack_from("<HHH", buf, p + 24)
        for i in range(a_count):
            ap = p + 16 + a_start + i * 20
            a_ns, a_name, a_raw = struct.unpack_from("<III", buf, ap)
            val = strs[a_raw] if a_raw != 0xFFFFFFFF and a_raw < len(strs) else ""
            res.append((strs[a_name], val))
    return res


if __name__ == "__main__":
    import sys
    data = open(sys.argv[1], "rb").read()
    dump_manifest(data)
