#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import hashlib, io, os, struct, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkcs12

CHUNK = 1 << 20
SIG_ALG_RSA_SHA256 = 0x0103
V2_BLOCK_ID = 0x7109871a
SIG_MAGIC = b'APK Sig Block 42'
DIGEST_INFO_PREFIX = bytes.fromhex('3031300d060960864801650304020105000420')


def realign(src, dst, align_default=4, align_so=4096):
    zin = zipfile.ZipFile(src)
    dropped = []
    with zipfile.ZipFile(dst, 'w', allowZip64=True) as zout:
        for info in zin.infolist():
            name = info.filename
            up = name.upper()
            if up.startswith('META-INF/') and (up.endswith('.SF') or up.endswith('.RSA')
                                               or up.endswith('.DSA') or up.endswith('.EC')
                                               or up.endswith('/MANIFEST.MF') or up == 'META-INF/MANIFEST.MF'):
                dropped.append(name)
                continue
            data = zin.read(name)
            zi = zipfile.ZipInfo(name, info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            extra = info.extra or b''
            if info.compress_type == zipfile.ZIP_STORED:
                align = align_so if name.endswith('.so') else align_default
                pos = zout.fp.tell()
                base = pos + 30 + len(name.encode('utf-8')) + len(extra)
                need = (-base) % align
                total = need if need >= 4 else need + align
                pad = total - 4
                extra = extra + struct.pack('<HH', 0xD935, pad) + b'\x00' * pad
            zi.extra = extra
            zout.writestr(zi, data)
    return dropped


def find_eocd(buf):
    lo = max(0, len(buf) - 65557)
    i = buf.rfind(b'PK\x05\x06', lo)
    while i >= 0:
        clen = struct.unpack_from('<H', buf, i + 20)[0]
        if i + 22 + clen == len(buf):
            return i
        i = buf.rfind(b'PK\x05\x06', lo, i)
    raise ValueError('EOCD not found')


def parse_eocd(buf):
    i = find_eocd(buf)
    cd_size = struct.unpack_from('<I', buf, i + 12)[0]
    cd_off = struct.unpack_from('<I', buf, i + 16)[0]
    return i, cd_off, cd_size


def chunked_digests(section):
    out = []
    for i in range(0, len(section), CHUNK):
        c = section[i:i + CHUNK]
        hh = hashlib.sha256()
        hh.update(b'\xa5')
        hh.update(struct.pack('<I', len(c)))
        hh.update(c)
        out.append(hh.digest())
    return out


def chunked_digest(section):
    return b''.join(chunked_digests(section))


def lp(b):
    return struct.pack('<I', len(b)) + b


def rsa_sign(key, msg):
    n, d = key['n'], key['d']
    k = (n.bit_length() + 7) // 8
    t = DIGEST_INFO_PREFIX + hashlib.sha256(msg).digest()
    em = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    m = int.from_bytes(em, 'big')
    s = pow(m, d, n)
    return s.to_bytes(k, 'big')


def _make_block(digests_list, key, certs):
    digests_field = b''.join(
        lp(struct.pack('<I', SIG_ALG_RSA_SHA256) + lp(d)) for d in digests_list)
    signed_data = (lp(digests_field)
                   + lp(b''.join(lp(c) for c in certs))
                   + lp(b''))
    sig = rsa_sign(key, signed_data)
    signatures = lp(lp(struct.pack('<I', SIG_ALG_RSA_SHA256) + lp(sig)))
    pubkey = lp(pkcs12.pkcs1_to_spki(key['n'], key['e']))
    signer = lp(signed_data) + signatures + pubkey
    v2value = lp(lp(signer))
    pair = struct.pack('<Q', len(v2value) + 4) + struct.pack('<I', V2_BLOCK_ID) + v2value
    size = len(pair) + 24
    return struct.pack('<Q', size) + pair + struct.pack('<Q', size) + SIG_MAGIC


def build_signing_block(buf):
    eocd_pos, cd_off, cd_size = parse_eocd(buf)
    s1 = buf[:cd_off]
    s2 = buf[cd_off:cd_off + cd_size]
    eocd = bytearray(buf[eocd_pos:])
    key, certs = KEY
    nchunks = sum(-(-len(x) // CHUNK) for x in (s1, s2, eocd))
    block = _make_block([b'\x00' * 32] * nchunks, key, certs)
    blen = len(block)
    patched = bytearray(eocd)
    struct.pack_into('<I', patched, 16, cd_off + blen)
    digests_list = chunked_digests(s1) + chunked_digests(s2) + chunked_digests(bytes(patched))
    block2 = _make_block(digests_list, key, certs)
    assert len(block2) == blen, (len(block2), blen)
    return block2, cd_off, cd_size, eocd_pos


KEY = None


def sign(src, dst, ks, pw):
    global KEY
    k, certs = pkcs12.read_p12(ks, pw)
    KEY = (pkcs12.rsa_params(k), certs)
    tmp = dst + '.aligned'
    dropped = realign(src, tmp)
    buf = open(tmp, 'rb').read()
    block, cd_off, cd_size, eocd_pos = build_signing_block(buf)
    new_cd_off = cd_off + len(block)
    body = buf[:cd_off] + block + buf[cd_off:]
    off = eocd_pos + len(block)
    out = bytearray(body)
    struct.pack_into('<I', out, off + 16, new_cd_off)
    open(dst, 'wb').write(bytes(out))
    os.unlink(tmp)
    return dropped


def _lp_read(b, p):
    n = struct.unpack_from('<I', b, p)[0]
    return b[p + 4:p + 4 + n], p + 4 + n


def verify(apk, key, certs):
    buf = open(apk, 'rb').read()
    eocd_pos, cd_off, cd_size = parse_eocd(buf)
    if bytes(buf[cd_off - 16:cd_off]) != SIG_MAGIC:
        print('  [!] 找不到 APK Signing Block magic'); return False
    size = struct.unpack_from('<Q', buf, cd_off - 24)[0]
    start = cd_off - 8 - size
    pairs_blob = buf[start + 8: cd_off - 24]
    pos, found = 0, None
    while pos < len(pairs_blob):
        plen, pid = struct.unpack_from('<QI', pairs_blob, pos)
        if pid == V2_BLOCK_ID:
            found = pairs_blob[pos + 12: pos + plen]
        pos += 8 + plen
    if found is None:
        print('  [!] 没有 v2 块'); return False
    signers, _ = _lp_read(found, 0)
    signer, _ = _lp_read(signers, 0)
    sd, p = _lp_read(signer, 0)
    sigs, p = _lp_read(signer, p)
    pubkey, _ = _lp_read(signer, p)
    digests, dp = _lp_read(sd, 0)
    certblob, dp = _lp_read(sd, dp)
    attrs, dp = _lp_read(sd, dp)
    stored = []
    q = 0
    alg = None
    while q < len(digests):
        rec, q = _lp_read(digests, q)
        alg = struct.unpack_from('<I', rec, 0)[0]
        stored.append(rec[8:8 + struct.unpack_from('<I', rec, 4)[0]])
    sigrec, _ = _lp_read(sigs, 0)
    salg = struct.unpack_from('<I', sigrec, 0)[0]
    sig, _ = _lp_read(sigrec, 4)
    certlen = struct.unpack_from('<I', certblob, 0)[0]
    cert = certblob[4:4 + certlen]
    block_start = cd_off - 8 - size
    calc = (chunked_digests(buf[:block_start]) + chunked_digests(buf[cd_off:cd_off + cd_size])
            + chunked_digests(bytes(buf[eocd_pos:])))
    ok_digest = calc == stored
    n, e, k = key['n'], key['e'], (key['n'].bit_length() + 7) // 8
    s_int = int.from_bytes(sig, 'big')
    em = pow(s_int, e, n).to_bytes(k, 'big')
    expect = DIGEST_INFO_PREFIX + hashlib.sha256(sd).digest()
    want = b'\x00\x01' + b'\xff' * (k - len(expect) - 3) + b'\x00' + expect
    ok_sig = em == want
    cert_ok = cert in certs
    print('  摘要(chunked SHA-256)匹配 :', ok_digest)
    print('  RSA 签名校验(证书公钥)     :', ok_sig)
    print('  签名证书 == keystore 证书  :', cert_ok)
    print('  EOCD cd_offset == 块后位置 :', struct.unpack_from('<I', buf, eocd_pos + 16)[0] == cd_off)
    return ok_digest and ok_sig and cert_ok


if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    ks = sys.argv[3] if len(sys.argv) > 3 else '/storage/emulated/0/脚本/AI/kova.jks'
    pw = sys.argv[4] if len(sys.argv) > 4 else 'kovapad'
    dropped = sign(src, dst, ks, pw)
    print('[+] 签名完成 ->', dst, os.path.getsize(dst), 'bytes')
    print('[+] 移除的旧签名文件:', dropped)
    key, certs = pkcs12.read_p12(ks, pw)
    verify(dst, pkcs12.rsa_params(key), certs)
