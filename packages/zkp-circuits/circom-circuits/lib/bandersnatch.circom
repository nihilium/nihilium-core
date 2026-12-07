pragma circom 2.1.2;
// Bandersnatch (twisted Edwards, a = -5) over BLS12-381 Fr, restricted to the prime-order subgroup. Written for this
// repo (MIT); constants come from params/curve/bandersnatch.toml through the generated params.circom.
//
// SOUNDNESS: the Edwards addition law here is incomplete (a and d are non-squares). BandersnatchAdd is sound only
// when both inputs are in the prime-order subgroup; then no denominator can vanish. Every externally supplied point
// must pass BandersnatchSubgroupCheck (witness Q with 4·Q == P) before it is added. Points derived inside the
// circuit from checked points, or from the generator, are subgroup points by construction. Doubling is complete.
include "./generated/params.circom";
include "./bitify.circom";

// ------------------------------------------------------------------ witness-side helpers (functions, no constraints)

function bs_add(x1, y1, x2, y2) {
    var a = BANDERSNATCH_A();
    var d = BANDERSNATCH_D();
    var t = d * x1 * x2 * y1 * y2;
    var dx = 1 + t;
    var dy = 1 - t;
    if (dx == 0 || dy == 0) {
        return [0, 0]; // off-curve sentinel: makes the subsequent on-curve check fail
    }
    return [(x1 * y2 + y1 * x2) / dx, (y1 * y2 - a * x1 * x2) / dy];
}

// k·(x, y) for an integer k < 2^254, by double-and-add.
function bs_mul(x, y, k) {
    var rx = 0;
    var ry = 1;
    var bx = x;
    var by = y;
    for (var i = 0; i < 254; i++) {
        if (((k >> i) & 1) == 1) {
            var s[2] = bs_add(rx, ry, bx, by);
            rx = s[0];
            ry = s[1];
        }
        var dbl[2] = bs_add(bx, by, bx, by);
        bx = dbl[0];
        by = dbl[1];
    }
    return [rx, ry];
}

// ------------------------------------------------------------------------------------------------- gadgets

template BandersnatchOnCurve() {
    signal input x;
    signal input y;
    signal x2 <== x * x;
    signal y2 <== y * y;
    BANDERSNATCH_A() * x2 + y2 === 1 + BANDERSNATCH_D() * x2 * y2;
}

// Unified affine addition. SOUND ONLY FOR SUBGROUP INPUTS (see the header).
template BandersnatchAdd() {
    signal input x1;
    signal input y1;
    signal input x2;
    signal input y2;
    signal output xout;
    signal output yout;
    var a = BANDERSNATCH_A();
    var d = BANDERSNATCH_D();
    signal beta <== x1 * y2;
    signal gamma <== y1 * x2;
    signal delta <== (-a * x1 + y1) * (x2 + y2);
    signal tau <== beta * gamma;
    xout <-- (beta + gamma) / (1 + d * tau);
    (1 + d * tau) * xout === beta + gamma;
    yout <-- (delta + a * beta - gamma) / (1 - d * tau);
    (1 - d * tau) * yout === delta + a * beta - gamma;
}

// Doubling of an on-curve point: x' = 2xy / (a x² + y²), y' = (y² - a x²) / (2 - a x² - y²). On the curve
// a x² + y² = 1 + d x² y², and both denominators are non-zero for every curve point (doubling is complete).
// The INPUT MUST BE ON THE CURVE: either constrained by BandersnatchOnCurve or derived from such a point.
template BandersnatchDbl() {
    signal input x;
    signal input y;
    signal output xout;
    signal output yout;
    var a = BANDERSNATCH_A();
    signal x2 <== x * x;
    signal y2 <== y * y;
    signal xy <== x * y;
    xout <-- 2 * xy / (a * x2 + y2);
    xout * (a * x2 + y2) === 2 * xy;
    yout <-- (y2 - a * x2) / (2 - a * x2 - y2);
    yout * (2 - a * x2 - y2) === y2 - a * x2;
}

// (x, y) is on the curve and in the prime-order subgroup: witness Q = (4^-1 mod r)·P, check Q on the curve and
// dbl(dbl(Q)) == P. Since 4·E is exactly the subgroup, this proves membership; P on the curve follows.
template BandersnatchSubgroupCheck() {
    signal input x;
    signal input y;
    signal qx;
    signal qy;
    var q[2] = bs_mul(x, y, COFACTOR_INV());
    qx <-- q[0];
    qy <-- q[1];
    component on = BandersnatchOnCurve();
    on.x <== qx;
    on.y <== qy;
    component d1 = BandersnatchDbl();
    d1.x <== qx;
    d1.y <== qy;
    component d2 = BandersnatchDbl();
    d2.x <== d1.xout;
    d2.y <== d1.yout;
    d2.xout === x;
    d2.yout === y;
}

// For a subgroup point, x == 0 exactly at the identity (0, 1). (0, -1) is the 2-torsion point outside it.
template BandersnatchNotIdentity() {
    signal input x;
    signal inv;
    inv <-- x != 0 ? 1 / x : 0;
    inv * x === 1;
}

// Select between the identity and P: b ? P : O, for a boolean b (2 constraints).
template BandersnatchSelect() {
    signal input b;
    signal input x;
    signal input y;
    signal output xout;
    signal output yout;
    xout <== b * x;
    yout <== b * (y - 1) + 1;
}

// k·G for a little-endian bit vector k (bits must be boolean; any integer below 2^n is fine). 3-bit windows:
// window w selects j·8^w·G (j = 0..7) from compile-time constants with a multilinear mux (3 constraints), and the
// windows are summed with complete subgroup additions. About 9 constraints per 3 bits.
template BandersnatchMulFix(n) {
    signal input in[n];
    signal output xout;
    signal output yout;
    var W = (n + 2) \ 3;
    var bits[300];
    for (var i = 0; i < 3 * W; i++) {
        bits[i] = i < n ? in[i] : 0;
    }
    signal s10[W];
    signal px[W];
    signal py[W];
    var base[2] = [BANDERSNATCH_GX(), BANDERSNATCH_GY()];
    component add[W];
    for (var w = 0; w < W; w++) {
        // table c[j] = j·base, base = 8^w·G
        var cx[8];
        var cy[8];
        cx[0] = 0;
        cy[0] = 1;
        for (var j = 1; j < 8; j++) {
            var s[2] = bs_add(cx[j - 1], cy[j - 1], base[0], base[1]);
            cx[j] = s[0];
            cy[j] = s[1];
        }
        var b0 = bits[3 * w];
        var b1 = bits[3 * w + 1];
        var b2 = bits[3 * w + 2];
        s10[w] <== b1 * b0;
        // f(b0, b1, b2) = (A210 b0b1 + A21 b1 + A20 b0 + A2)·b2 + (A10 b0b1 + A1 b1 + A0 b0 + A), the multilinear
        // interpolation of c[b0 + 2 b1 + 4 b2]
        px[w] <== (
            (cx[7] - cx[6] - cx[5] + cx[4] - cx[3] + cx[2] + cx[1] - cx[0]) * s10[w]
            + (cx[6] - cx[4] - cx[2] + cx[0]) * b1
            + (cx[5] - cx[4] - cx[1] + cx[0]) * b0
            + (cx[4] - cx[0])
        ) * b2 + (cx[3] - cx[2] - cx[1] + cx[0]) * s10[w] + (cx[2] - cx[0]) * b1 + (cx[1] - cx[0]) * b0 + cx[0];
        py[w] <== (
            (cy[7] - cy[6] - cy[5] + cy[4] - cy[3] + cy[2] + cy[1] - cy[0]) * s10[w]
            + (cy[6] - cy[4] - cy[2] + cy[0]) * b1
            + (cy[5] - cy[4] - cy[1] + cy[0]) * b0
            + (cy[4] - cy[0])
        ) * b2 + (cy[3] - cy[2] - cy[1] + cy[0]) * s10[w] + (cy[2] - cy[0]) * b1 + (cy[1] - cy[0]) * b0 + cy[0];
        // next window base: 8·base
        var b2x[2] = bs_add(base[0], base[1], base[0], base[1]);
        var b4x[2] = bs_add(b2x[0], b2x[1], b2x[0], b2x[1]);
        base = bs_add(b4x[0], b4x[1], b4x[0], b4x[1]);
    }
    var accx = px[0];
    var accy = py[0];
    for (var w = 1; w < W; w++) {
        add[w] = BandersnatchAdd();
        add[w].x1 <== accx;
        add[w].y1 <== accy;
        add[w].x2 <== px[w];
        add[w].y2 <== py[w];
        accx = add[w].xout;
        accy = add[w].yout;
    }
    xout <== accx;
    yout <== accy;
}

// k·P for a subgroup point P (CALLER MUST CHECK P) and boolean bits k (little-endian). MSB-first double-and-add;
// every intermediate is a multiple of P, so all additions are complete. About 13 constraints per bit.
template BandersnatchMulAny(n) {
    signal input in[n];
    signal input x;
    signal input y;
    signal output xout;
    signal output yout;
    component sel[n];
    component dbl[n];
    component add[n];
    sel[n - 1] = BandersnatchSelect();
    sel[n - 1].b <== in[n - 1];
    sel[n - 1].x <== x;
    sel[n - 1].y <== y;
    var accx = sel[n - 1].xout;
    var accy = sel[n - 1].yout;
    for (var k = 1; k < n; k++) {
        var i = n - 1 - k;
        dbl[i] = BandersnatchDbl();
        dbl[i].x <== accx;
        dbl[i].y <== accy;
        sel[i] = BandersnatchSelect();
        sel[i].b <== in[i];
        sel[i].x <== x;
        sel[i].y <== y;
        add[i] = BandersnatchAdd();
        add[i].x1 <== dbl[i].xout;
        add[i].y1 <== dbl[i].yout;
        add[i].x2 <== sel[i].xout;
        add[i].y2 <== sel[i].yout;
        accx = add[i].xout;
        accy = add[i].yout;
    }
    xout <== accx;
    yout <== accy;
}
