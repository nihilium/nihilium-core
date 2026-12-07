pragma circom 2.1.2;
// Compare a little-endian bit vector with a compile-time constant, for any field (MIT, no circomlib).
// It replaces circomlib's CompConstant / AliasCheck, which hard-code a 254-bit field.
//
// Inputs must already be constrained to be boolean. One constraint per bit. It scans from the most significant
// bit, tracking eq = "prefix equals c's prefix" and lt = "prefix is already below c's prefix".
template BitsCompareConst(n, c) {
    signal input in[n];
    signal output lt;   // value <  c
    signal output le;   // value <= c
    signal e[n];
    var eqv = 1;
    var ltv = 0;
    for (var k = 0; k < n; k++) {
        var i = n - 1 - k;
        var cb = (c >> i) & 1;
        e[i] <== eqv * in[i];
        if (cb == 1) {
            // c has a 1 here: a 0 bit with equal prefix makes the value smaller
            ltv = ltv + eqv - e[i];
            eqv = e[i];
        } else {
            // c has a 0 here: equality continues only with a 0 bit
            eqv = eqv - e[i];
        }
    }
    lt <== ltv;
    le <== ltv + eqv;
}

// Constrain value(in) < c (in must be boolean).
template AssertBitsLessThan(n, c) {
    signal input in[n];
    component cmp = BitsCompareConst(n, c);
    cmp.in <== in;
    cmp.lt === 1;
}
