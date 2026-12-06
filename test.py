import hmac, hashlib

def extract(salt, ikm): return hmac.new(salt, ikm, hashlib.sha256).digest()

def expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:n]

def label(secret, lab, ctx, n):
    full = b"tls13 " + lab
    info = n.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx
    return expand(secret, info, n)

shared     = bytes.fromhex("538BE4429971BD026D982B6E3F66E8F2111AC42598D948579DA045567CB0DB6C")
hello_hash = bytes.fromhex("4e0b513fa64ace5da8ca076f48bc139283c82a1f393427a7cb72877e2773c187")

early   = extract(bytes(32), bytes(32))
derived = label(early, b"derived", hashlib.sha256(b"").digest(), 32)
hs      = extract(derived, shared)
s_hs    = label(hs, b"s hs traffic", hello_hash, 32)
print("early  ", early.hex())    # should start 33ad0a1c607ec03b...
print("s_hs   ", s_hs.hex())     # compare with your 10ac63a7...
print("key    ", label(s_hs, b"key", b"", 32).hex())
print("iv     ", label(s_hs, b"iv",  b"", 12).hex())