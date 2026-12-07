pragma circom 2.1.2;
// Exponential EC-ElGamal on one chunk: eph = n·G, c = m·G + n·pk. Matches nihilium-crypto `elgamal`.
// pk must be a subgroup point (the caller checks it); m is given as bits and n as 253 bits.
include "./generated/params.circom";
include "./bandersnatch.circom";

template ElGamalEncryptChunk(mbits) {
    signal input m[mbits];
    signal input nonce[SUBGROUP_ORDER_BITS()];
    signal input pkx;
    signal input pky;
    signal output ephx;
    signal output ephy;
    signal output cx;
    signal output cy;
    var NS = SUBGROUP_ORDER_BITS();
    component eph = BandersnatchMulFix(NS);
    eph.in <== nonce;
    ephx <== eph.xout;
    ephy <== eph.yout;
    component mask = BandersnatchMulAny(NS);
    mask.in <== nonce;
    mask.x <== pkx;
    mask.y <== pky;
    component enc = BandersnatchMulFix(mbits);
    enc.in <== m;
    component c = BandersnatchAdd();
    c.x1 <== enc.xout;
    c.y1 <== enc.yout;
    c.x2 <== mask.xout;
    c.y2 <== mask.yout;
    cx <== c.xout;
    cy <== c.yout;
}
