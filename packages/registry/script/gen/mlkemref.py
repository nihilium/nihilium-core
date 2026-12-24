"""Reference ML-KEM-1024 K-PKE.KeyGen (FIPS 203 Algorithm 13), encapsulation key only."""
import hashlib
q, k, eta1 = 3329, 4, 2
def brv7(i): return int(format(i, "07b")[::-1], 2)
ZETAS = [pow(17, brv7(i), q) for i in range(128)]
GAMMAS = [pow(17, 2 * brv7(i) + 1, q) for i in range(128)]
def sample_ntt(seed34):
    out, buf = [], hashlib.shake_128(seed34).digest(168 * 8)
    i = 0
    while len(out) < 256:
        d1 = buf[i] + 256 * (buf[i + 1] % 16); d2 = (buf[i + 1] >> 4) + 16 * buf[i + 2]; i += 3
        if d1 < q: out.append(d1)
        if d2 < q and len(out) < 256: out.append(d2)
    return out
def cbd(b):
    bits = [(b[i // 8] >> (i % 8)) & 1 for i in range(len(b) * 8)]
    return [(sum(bits[4 * i:4 * i + 2]) - sum(bits[4 * i + 2:4 * i + 4])) % q for i in range(256)]
def ntt(f):
    f = f[:]; i = 1; ln = 128
    while ln >= 2:
        for start in range(0, 256, 2 * ln):
            z = ZETAS[i]; i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % q; f[j + ln] = (f[j] - t) % q; f[j] = (f[j] + t) % q
        ln //= 2
    return f
def mulntt(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % q; h[2 * i + 1] = (a0 * b1 + a1 * b0) % q
    return h
def enc12(f):
    v = sum(c << (12 * i) for i, c in enumerate(f)); return v.to_bytes(384, "little")
def keygen_ek(d):
    g = hashlib.sha3_512(d + bytes([k])).digest(); rho, sigma = g[:32], g[32:]
    A = [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    prf = lambda n: hashlib.shake_256(sigma + bytes([n])).digest(64 * eta1)
    s = [ntt(cbd(prf(n))) for n in range(k)]
    e = [ntt(cbd(prf(k + n))) for n in range(k)]
    t = []
    for i in range(k):
        acc = e[i][:]
        for j in range(k):
            m = mulntt(A[i][j], s[j]); acc = [(x + y) % q for x, y in zip(acc, m)]
        t.append(acc)
    return b"".join(enc12(x) for x in t) + rho
if __name__ == "__main__":
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    rows = [l.split() for l in open(os.path.join(here, "mlkem1024_vectors.txt"))]
    for d, ek in rows:
        assert keygen_ek(bytes.fromhex(d)).hex() == ek, "mismatch with the Rust crate"
    print("reference matches the Rust crate on", len(rows), "seeds")
