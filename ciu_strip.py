#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import axml

MARKERS = (b"cloudinject", b"CloudInject", b"com.cloudinject")
MANIFEST = "AndroidManifest.xml"


def is_cloudinject_asset(data: bytes) -> bool:
    if not data.startswith(b"PK\x03\x04"):
        return False
    try:
        inner = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return False
    names = inner.namelist()
    if MANIFEST not in names:
        return False
    try:
        mf = inner.read(MANIFEST)
    except Exception:
        return False
    if any(m in mf for m in MARKERS):
        return True
    try:
        strs, _ = axml.parse_string_pool(mf, 8)
    except Exception:
        return False
    return any("cloudinject" in s.lower() for s in strs)


def patch_manifest(raw: bytes, keep_app_if: str = None):
    removed = []
    new, gone = axml.delete_attr(
        raw, "application", "name",
        predicate=lambda v: not v.startswith("android.") and (keep_app_if is None or v != keep_app_if))
    removed += gone
    return new, removed


def repack(src, dst, manifest_new=None, drop_assets=True):
    zin = zipfile.ZipFile(src)
    dropped = []
    with zipfile.ZipFile(dst, "w", allowZip64=True) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == MANIFEST and manifest_new is not None:
                data = manifest_new
            elif drop_assets and info.filename.startswith("assets/"):
                if is_cloudinject_asset(data):
                    dropped.append(info.filename)
                    continue
            zi = zipfile.ZipInfo(info.filename, info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)
    return dropped


def run(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0:
        raise RuntimeError("%s\n%s" % (" ".join(cmd), out))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--ks")
    ap.add_argument("--ks-pass", default="kovapad")
    ap.add_argument("--key-pass", default=None)
    ap.add_argument("--alias", default="kovapad")
    ap.add_argument("--no-sign", action="store_true")
    ap.add_argument("--keep-assets", action="store_true")
    ap.add_argument("--app-name", default=None)
    a = ap.parse_args()

    zin = zipfile.ZipFile(a.input)
    raw = zin.read(MANIFEST)
    app_attrs = dict(axml.list_attrs(raw, "application"))
    shell = app_attrs.get("name", "")
    print("[*] 原 application name = %r" % shell)
    new_manifest, removed = patch_manifest(raw, a.app_name)
    print("[*] manifest: %d -> %d bytes, removed=%s" % (len(raw), len(new_manifest), removed))

    tmpdir = tempfile.mkdtemp(prefix="ciu_")
    unsigned = os.path.join(tmpdir, "unsigned.apk")
    dropped = repack(a.input, unsigned, new_manifest, drop_assets=not a.keep_assets)
    print("[*] 删除的注入资产: %s" % (dropped or "无"))

    if a.no_sign:
        shutil.move(unsigned, a.output)
        print("[+] 未签名输出: %s" % a.output)
        return

    aligned = os.path.join(tmpdir, "aligned.apk")
    run(["zipalign", "-f", "-p", "4", unsigned, aligned])
    print("[*] zipalign OK")
    if not a.ks:
        raise SystemExit("需要 --ks keystore 或 --no-sign")
    keypass = a.key_pass or a.ks_pass
    run(["apksigner", "sign",
         "--ks", a.ks,
         "--ks-pass", "pass:" + a.ks_pass,
         "--key-pass", "pass:" + keypass,
         "--ks-key-alias", a.alias,
         "--v1-signing-enabled", "true",
         "--v2-signing-enabled", "true",
         "--v3-signing-enabled", "true",
         "--out", a.output, aligned])
    print("[*] 签名 OK")
    print(run(["apksigner", "verify", "--print-certs", a.output]).splitlines()[0])
    shutil.rmtree(tmpdir, ignore_errors=True)
    print("[+] 输出: %s (%d bytes)" % (a.output, os.path.getsize(a.output)))


if __name__ == "__main__":
    main()
