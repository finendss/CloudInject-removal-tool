#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import hashlib, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lib'))
import pyaes

UNIV_SEQ = 0x30


class TLV:
    __slots__ = ('tag', 'hdr', 'body', 'raw')

    def __init__(self, raw):
        self.raw = raw[:len(raw)]
        self.tag = raw[0]
        l = raw[1]
        i = 2
        if l & 0x80:
            n = l & 0x7f
            l = int.from_bytes(raw[2:2 + n], 'big')
            i = 2 + n
        self.hdr = i
        self.body = raw[i:i + l]
        self.raw = raw[:i + l]

    def children(self):
        out, pos, b = [], 0, self.body
        while pos < len(b):
            t = TLV(b[pos:])
            out.append(t)
            pos += t.hdr + len(t.body)
        return out

    def octets(self):
        return self.body

    def oid(self):
        b = self.body
        parts = [b[0] // 40, b[0] % 40]
        v = 0
        for x in b[1:]:
            v = (v << 7) | (x & 0x7f)
            if not x & 0x80:
                parts.append(v)
                v = 0
        return '.'.join(map(str, parts))

    def integer(self):
        return int.from_bytes(self.body, 'big')


def parse_der(data):
    return TLV(data)


def aes_cbc_decrypt(key, iv, data):
    mode = pyaes.AESModeOfOperationCBC(key, iv=iv)
    return b''.join(mode.decrypt(data[i:i + 16]) for i in range(0, len(data) - len(data) % 16, 16))


PRF = {'1.2.840.113549.2.7': 'sha1', '1.2.840.113549.2.8': 'sha224',
       '1.2.840.113549.2.9': 'sha256', '1.2.840.113549.2.10': 'sha384',
       '1.2.840.113549.2.11': 'sha512'}
AES256CBC = '2.16.840.1.101.3.4.1.42'
AES128CBC = '2.16.840.1.101.3.4.1.2'


def pbes2_decrypt(alg_tlv, ciphertext, password):
    params = alg_tlv.children()[1]
    kdf, enc = params.children()
    assert kdf.children()[0].oid() == '1.2.840.113549.1.5.12'
    kp = kdf.children()[1].children()
    salt = kp[0].octets()
    iters = kp[1].integer()
    prf = 'sha1'
    for c in kp[2:]:
        if c.tag == UNIV_SEQ:
            prf = PRF.get(c.children()[0].oid(), 'sha1')
    encalg = enc.children()[0].oid()
    keylen = 32 if encalg == AES256CBC else 16
    iv = enc.children()[1].octets()
    for pwd in (password.encode('utf-8'), password.encode('utf-16-be')):
        key = hashlib.pbkdf2_hmac(prf, pwd, salt, iters, keylen)
        pt = aes_cbc_decrypt(key, iv, ciphertext)
        pad = pt[-1]
        if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
            body = pt[:-pad]
            try:
                t = TLV(body)
                if t.hdr + len(t.body) == len(body) and t.tag == UNIV_SEQ:
                    return body
            except Exception:
                pass
    raise ValueError('pbes2 decrypt failed')


def read_p12(path, password):
    root = parse_der(open(path, 'rb').read())
    authsafe = root.children()[1]
    inner = authsafe.children()[1]
    authed = TLV(inner.children()[0].octets())
    key, certs = None, []
    for ci in authed.children():
        oid = ci.children()[0].oid()
        if oid == '1.2.840.113549.1.7.6':
            ed = ci.children()[1].children()[0]
            ec = ed.children()[1].children()
            alg = ec[1]
            enc = ec[2].body
            content = pbes2_decrypt(alg, enc, password)
        else:
            content = ci.children()[1].children()[0].octets()
        for bag in TLV(content).children():
            ch = bag.children()
            bid = ch[0].oid()
            val = ch[1].children()[0]
            if bid == '1.2.840.113549.1.12.10.1.1':
                key = bytes(val.body)
            elif bid == '1.2.840.113549.1.12.10.1.2':
                epki = val.children()
                key = pbes2_decrypt(epki[0], epki[1].octets(), password)
            elif bid == '1.2.840.113549.1.12.10.1.3':
                certs.append(val.children()[1].children()[0].octets())
    return key, certs


def rsa_params(pkcs8_der):
    pki = TLV(pkcs8_der).children()
    rsa = TLV(pki[2].octets()).children()
    return dict(n=rsa[1].integer(), e=rsa[2].integer(), d=rsa[3].integer(),
                p=rsa[4].integer(), q=rsa[5].integer(),
                dp=rsa[6].integer(), dq=rsa[7].integer(), qinv=rsa[8].integer(),
                pkcs1_der=pki[2].octets())


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def der_int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, 'big') if v else b'\x00'
    if b[0] & 0x80:
        b = b'\x00' + b
    return tlv(0x02, b)


def der_oid(s):
    parts = [int(x) for x in s.split('.')]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7f]
        p >>= 7
        while p:
            chunk.append((p & 0x7f) | 0x80)
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def seq(*items):
    return tlv(0x30, b''.join(items))


def bitstring(data):
    return tlv(0x03, b'\x00' + data)


NUL = b'\x05\x00'


def der_pubkey(n, e):
    return seq(der_int(n), der_int(e))


def pkcs1_to_spki(n, e):
    return seq(seq(der_oid('1.2.840.113549.1.1.1'), NUL), bitstring(der_pubkey(n, e)))


if __name__ == '__main__':
    ks = sys.argv[1]
    pw = sys.argv[2] if len(sys.argv) > 2 else 'kovapad'
    key, certs = read_p12(ks, pw)
    r = rsa_params(key)
    print('keysize=%d e=%d certs=%d' % (r['n'].bit_length(), r['e'], len(certs)))
    print('spki len', len(pkcs1_to_spki(r['n'], r['e'])))
    base = os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(base, 'cert0.der'), 'wb').write(certs[0])
    print('cert0.der saved')
