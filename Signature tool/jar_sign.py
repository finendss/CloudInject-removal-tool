#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import base64, hashlib, os, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkcs12

SHA256_OID = '2.16.840.1.101.3.4.2.1'
DATA_OID = '1.2.840.113549.1.7.1'
RSA_OID = '1.2.840.113549.1.1.1'
SIGNED_DATA_OID = '1.2.840.113549.1.7.2'
NUL = b'\x05\x00'
SHA256_DI = bytes.fromhex('3031300d060960864801650304020105000420')

sq = pkcs12.seq
tlv = pkcs12.tlv
oid = pkcs12.der_oid
di = pkcs12.der_int


def b64lines(prefix, value, limit=70):
    line = prefix + value
    out = [line[:limit]]
    line = line[limit:]
    while line:
        out.append(' ' + line[:limit - 1] if False else ' ' + line[:limit - 1][: limit - 1])
        line = line[limit - 1:]
    return '\r\n'.join(out)


def rsa_sign(key, msg):
    n, d = key['n'], key['d']
    k = (n.bit_length() + 7) // 8
    t = SHA256_DI + hashlib.sha256(msg).digest()
    em = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    return pow(int.from_bytes(em, 'big'), d, n).to_bytes(k, 'big')


def build_entries(src, key, certs):
    zin = zipfile.ZipFile(src)
    secs = []
    for info in zin.infolist():
        n = info.filename
        up = n.upper()
        if up.startswith('META-INF/') and (up.endswith(('.SF', '.RSA', '.DSA', '.EC')) or up == 'META-INF/MANIFEST.MF'):
            continue
        data = zin.read(n)
        dg = base64.b64encode(hashlib.sha256(data).digest()).decode()
        sec = "%s\r\n%s\r\n\r\n" % (b64lines('Name: ', n), b64lines('SHA-256-Digest: ', dg))
        secs.append((n, sec))
    manifest = ("Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n\r\n"
                + ''.join(s for _, s in secs)).encode('utf-8')
    sf = ["Signature-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n"
          + b64lines('SHA-256-Digest-Manifest: ',
                     base64.b64encode(hashlib.sha256(manifest).digest()).decode())
          + "\r\n\r\n"]
    for name, sec in secs:
        d = base64.b64encode(hashlib.sha256(sec.encode('utf-8')).digest()).decode()
        sf.append("%s\r\n%s\r\n\r\n" % (b64lines('Name: ', name), b64lines('SHA-256-Digest: ', d)))
    sf_bytes = ''.join(sf).encode('utf-8')

    cert = certs[0]
    tbs = pkcs12.TLV(cert).children()[0].children()
    base = 1 if tbs[0].tag == 0xA0 else 0
    serial_tlv = tbs[base]
    issuer_tlv = tbs[base + 2]
    alg_sha = sq(oid(SHA256_OID), NUL)
    alg_rsa = sq(oid(RSA_OID), NUL)
    signer_info = sq(di(1), sq(issuer_tlv.raw, serial_tlv.raw), alg_sha, alg_rsa,
                     tlv(0x04, rsa_sign(key, sf_bytes)))
    signed_data = sq(di(1), tlv(0x31, alg_sha),
                     sq(oid(DATA_OID), tlv(0xA0, tlv(0x04, sf_bytes))),
                     tlv(0xA0, cert), tlv(0x31, signer_info))
    pkcs7 = sq(oid(SIGNED_DATA_OID), tlv(0xA0, signed_data))
    return manifest, sf_bytes, pkcs7


def sign(src, dst, ks, pw):
    key_blob, certs = pkcs12.read_p12(ks, pw)
    key = pkcs12.rsa_params(key_blob)
    manifest, sf, pkcs7 = build_entries(src, key, certs)
    zin = zipfile.ZipFile(src)
    with zipfile.ZipFile(dst, 'w', allowZip64=True) as zout:
        for info in zin.infolist():
            n = info.filename
            up = n.upper()
            if up.startswith('META-INF/') and (up.endswith(('.SF', '.RSA', '.DSA', '.EC')) or up == 'META-INF/MANIFEST.MF'):
                continue
            zi = zipfile.ZipInfo(n, info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            zi.extra = info.extra or b''
            zout.writestr(zi, zin.read(n))
        for name, data in (('META-INF/MANIFEST.MF', manifest),
                           ('META-INF/CERT.SF', sf),
                           ('META-INF/CERT.RSA', pkcs7)):
            zi = zipfile.ZipInfo(name, (2026, 10, 25, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zout.writestr(zi, data)
    return len(manifest), len(sf), len(pkcs7)


if __name__ == '__main__':
    src, dst, ks = sys.argv[1], sys.argv[2], sys.argv[3]
    pw = sys.argv[4] if len(sys.argv) > 4 else 'kovapad'
    m, s, p = sign(src, dst, ks, pw)
    print('[+] v1 签名完成:', dst, os.path.getsize(dst), 'bytes')
    print('    MANIFEST.MF %d B / CERT.SF %d B / CERT.RSA %d B' % (m, s, p))
