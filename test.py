KEY = bytes.fromhex(
    "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
)
MSG = b"Cryptographic Forum Research Group"

P = (1 << 130) - 5
M44 = (1 << 44) - 1


def limbs(x):
    """Split an integer into the 44/44/rest limbs."""
    return (x & M44, (x >> 44) & M44, x >> 88)


def show(label, x):
    l0, l1, l2 = limbs(x)
    print(f"{label:<22} {l0:x} {l1:x} {l2:x}")


# ---- key setup ----
r_bytes = bytearray(KEY[:16])
for i in (3, 7, 11, 15):
    r_bytes[i] &= 15
for i in (4, 8, 12):
    r_bytes[i] &= 252

r = int.from_bytes(r_bytes, "little")
s = int.from_bytes(KEY[16:], "little")

print("r clamped bytes:", bytes(r_bytes).hex())
show("r limbs", r)
show("s limbs", s)
print()

# ---- blocks ----
a = 0
for idx in range(0, len(MSG), 16):
    chunk = MSG[idx:idx + 16]
    n = int.from_bytes(chunk + b"\x01", "little")  # appends the 1 byte, also for the tail

    print(f"block {idx // 16}: chunk = {chunk.hex()} ({len(chunk)} bytes)")
    show("  n", n)
    show("  acc before", a)
    show("  acc after add", a + n)
    a = ((a + n) * r) % P
    show("  acc after mul (frozen)", a)
    print()

# ---- finish ----
print("finish")
show("  acc (frozen)", a)

t = a + s
show("  a + s", t)

t &= (1 << 128) - 1
show("  a + s mod 2^128", t)

lo = t & ((1 << 64) - 1)
hi = t >> 64
print(f"  lo = {lo:x}")
print(f"  hi = {hi:x}")

tag = t.to_bytes(16, "little")
print("  tag      =", tag.hex())
print("  expected = a8061dc1305136c6c22b8baf0c0127a9")