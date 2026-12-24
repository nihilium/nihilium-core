"""Cuts the NIST ACVP and Wycheproof vector files down to the parameter sets this crate uses.

Usage: python3 trim.py <directory with the downloaded files> <output directory>
Inputs (file names as downloaded):
  ACVP-Server gen-val/json-files/<name>/internalProjection.json saved as <name>.json
  Wycheproof testvectors_v1/<name>.json saved as w_<name>.json
"""
import json, sys
src, out = sys.argv[1], sys.argv[2]
ACVP = "usnistgov/ACVP-Server@3adf0837732eab0f801b387692b2db2166687208"
WYCHE = "C2SP/wycheproof@cb2308fa39a7451e03405ef4796d62dc9924d82d"
def load(n): return json.load(open(f"{src}/{n}.json"))
def groups(n, **want):
    return [g for g in load(n)["testGroups"] if all(g.get(k) == v for k, v in want.items())]
def pick(tests, keys, limit=None):
    return [{k: t[k] for k in keys} for t in (tests[:limit] if limit else tests)]
def dump(name, obj):
    json.dump(obj, open(f"{out}/{name}.json", "w"), separators=(",", ":"))

kg = groups("ML-KEM-keyGen-FIPS203", parameterSet="ML-KEM-1024")[0]["tests"]
en = groups("ML-KEM-encapDecap-FIPS203", parameterSet="ML-KEM-1024", function="encapsulation")[0]["tests"]
de = groups("ML-KEM-encapDecap-FIPS203", parameterSet="ML-KEM-1024", function="decapsulation")[0]["tests"]
ekc = groups("ML-KEM-encapDecap-FIPS203", parameterSet="ML-KEM-1024", function="encapsulationKeyCheck")[0]["tests"]
dump("mlkem1024", {"source": ACVP, "keygen": pick(kg, ["d", "z", "ek"], 10), "encaps": pick(en, ["ek", "m", "c", "k"], 10),
                   "decaps": pick(de, ["dk", "c", "k"]), "ek_check": pick(ekc, ["ek", "testPassed"])})

kg = groups("ML-DSA-keyGen-FIPS204", parameterSet="ML-DSA-87")[0]["tests"]
sv = groups("ML-DSA-sigVer-FIPS204", parameterSet="ML-DSA-87", signatureInterface="external", preHash="pure")[0]["tests"]
sg = groups("ML-DSA-sigGen-FIPS204", parameterSet="ML-DSA-87", signatureInterface="external", preHash="pure", deterministic=True)[0]["tests"]
dump("mldsa87", {"source": ACVP, "keygen": pick(kg, ["seed", "pk"], 5),
                 "sigver": pick(sv, ["pk", "message", "context", "signature", "testPassed"]),
                 "siggen": pick(sg, ["sk", "message", "context", "signature"], 3)})

sv = groups("ECDSA-SigVer-FIPS186-5", curve="P-521", hashAlg="SHA2-512")[0]["tests"]
kg = [t for g in groups("ECDSA-KeyGen-FIPS186-5", curve="P-521") for t in g["tests"]]
w = load("w_ecdh_secp521r1_ecpoint_test")["testGroups"][0]["tests"]
unc = [t for t in w if len(t["public"]) == 266 and t["public"].startswith("04")]
ecdh = [t for t in unc if t["result"] != "valid"] + [t for t in unc if t["result"] == "valid" and "edge" in t["comment"]][:40] \
     + [t for t in unc if t["result"] == "valid" and "edge" not in t["comment"]][:20]
dump("p521", {"source": ACVP + " and " + WYCHE, "ecdsa_sigver": pick(sv, ["message", "qx", "qy", "r", "s", "testPassed"]),
              "keygen": pick(kg, ["d", "qx", "qy"]), "ecdh": pick(ecdh, ["tcId", "public", "private", "shared", "result"])})

hk = [t for g in load("w_hkdf_sha512_test")["testGroups"] for t in g["tests"]]
ag = [t for g in load("w_aes_gcm_test")["testGroups"] if (g["keySize"], g["ivSize"], g["tagSize"]) == (256, 96, 128) for t in g["tests"]]
dump("symmetric", {"source": WYCHE, "hkdf_sha512": pick(hk, ["tcId", "ikm", "salt", "info", "size", "okm", "result"]),
                   "aes256gcm": pick(ag, ["tcId", "key", "iv", "aad", "msg", "ct", "tag", "result"])})
for n in ("mlkem1024", "mldsa87", "p521", "symmetric"):
    d = json.load(open(f"{out}/{n}.json"))
    print(n, {k: len(v) for k, v in d.items() if isinstance(v, list)})
