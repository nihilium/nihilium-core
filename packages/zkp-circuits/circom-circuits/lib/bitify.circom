pragma circom 2.1.2;
// Bit decomposition over the BLS12-381 scalar field (255-bit prime). Written for this repo (MIT), no circomlib.
//
// Num2Bits(n) with n <= 254 is unique, because 2^254 < p. For 255 bits use Num2BitsStrict, which also proves
// value <= p - 1, so there is no aliasing (a value and value + p sharing a decomposition).
include "./generated/params.circom";
include "./compare_const.circom";

template Num2Bits(n) {
    assert(n <= 254);
    signal input in;
    signal output out[n];
    var acc = 0;
    var e = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        acc += out[i] * e;
        e = e + e;
    }
    acc === in;
}

template Bits2Num(n) {
    signal input in[n];
    signal output out;
    var acc = 0;
    var e = 1;
    for (var i = 0; i < n; i++) {
        acc += in[i] * e;
        e = e + e;
    }
    out <== acc;
}

// Canonical 255-bit decomposition: the bits are boolean, recompose to `in`, and their integer value is <= p - 1.
template Num2BitsStrict() {
    var n = FIELD_BITS();
    signal input in;
    signal output out[n];
    var acc = 0;
    var e = 1;
    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        acc += out[i] * e;
        e = e + e;
    }
    acc === in;
    component le = BitsCompareConst(n, FIELD_MODULUS_MINUS_ONE());
    le.in <== out;
    le.le === 1;
}
