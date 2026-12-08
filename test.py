import hashlib, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def extract(s, k): return hmac.new(s, k, hashlib.sha256).digest()
def expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def label(s, lab, ctx, n):
    full = b"tls13 " + lab
    return expand(s, n.to_bytes(2,"big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx, n)

ch, sh, rec = (open(f,"rb").read() for f in ("ch.bin","sh.bin","rec.bin"))
priv = bytes.fromhex("8894878540cb0c77bd76bcbfac821c83e952186e694bbf0f9265b3a5cc88f343")
srv_pub = bytes.fromhex("0bb8f63ebe0defa3d5b86812b60c6e7cde998362b09e0b4fdc65f8674948db4e")

shared = X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(srv_pub))
print("shared", shared.hex())            # compare with your C log
th = hashlib.sha256(ch + sh).digest()
print("hash  ", th.hex())                # compare with your C log

early = extract(bytes(32), bytes(32))
hs = extract(label(early, b"derived", hashlib.sha256(b"").digest(), 32), shared)
s_hs = label(hs, b"s hs traffic", th, 32)

key, iv = label(s_hs, b"key", b"", 32), label(s_hs, b"iv", b"", 12)
print("key", key.hex())
print("iv ", iv.hex())

try:
    pt = ChaCha20Poly1305(key).decrypt(iv, rec[5:], rec[:5])
    print("OK", pt[:8].hex())
except Exception as e:
    print("tag failed", e)