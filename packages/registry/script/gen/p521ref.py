"""Reference P-521 arithmetic (affine, Python integers) for the comb table and the test vectors."""
import random
p = 2**521 - 1
b = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
Gx = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
Gy = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650
n = 0x000001fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P; x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        l = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p) % p
    else:
        l = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (l * l - x1 - x2) % p
    return (x3, (l * (x1 - x3) - y1) % p)
def mul(k, P):
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
G = (Gx, Gy)
assert (Gy * Gy - (Gx**3 - 3 * Gx + b)) % p == 0
assert mul(n, G) is None
def limbs(v):  # a0, a1, a2 as three 32-byte big-endian words
    return b"".join(((v >> (256 * i)) & (2**256 - 1)).to_bytes(32, "big") for i in range(3))
def sec1(P): return b"\x04" + P[0].to_bytes(66, "big") + P[1].to_bytes(66, "big")
def self_check():
    """Compares against the `cryptography` package. Returns False if it is not installed."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        return False
    rnd = random.Random(1)
    for _ in range(5):
        k = rnd.randrange(1, n)
        pub = ec.derive_private_key(k, ec.SECP521R1()).public_key().public_numbers()
        assert mul(k, G) == (pub.x, pub.y)
    return True
H, A = 5, 105
def generate():
    # Lim-Lee comb, H rows of A bits: T[u] = sum over the set bits j of u of 2^(A j) * G
    rows = [mul(2 ** (A * j), G) for j in range(H)]
    tbl = []
    for u in range(1, 2 ** H):
        P = None
        for j in range(H):
            if (u >> j) & 1: P = add(P, rows[j])
        tbl.append(P)
    table = b"".join(limbs(c) for P in tbl for c in P)
    assert len(table) == 31 * 192
    rnd = random.Random(521)
    ks = [1, 2, 31, 32, 33, n - 1, n - 2, (n - 1) // 2, (n + 1) // 2, 2**520, 2**520 + 1, 2**105, 2**105 - 1,
          2**420 + 2**315 + 2**210 + 2**105 + 1]
    ks += [rnd.randrange(1, n) for _ in range(10)]
    # every table entry must be used by at least one vector
    used = set()
    for k in ks:
        for i in range(A):
            used.add(sum(((k >> (A * j + i)) & 1) << j for j in range(H)))
    assert used >= set(range(1, 2 ** H)), "a table entry is not exercised"
    vec = [{"x": "0x" + k.to_bytes(66, "big").hex(), "point": "0x" + sec1(mul(k, G)).hex()} for k in ks]
    return {"table": table.hex(), "vectors": vec}
if __name__ == "__main__":
    print("checked against the cryptography package:", self_check())
