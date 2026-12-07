pragma circom 2.1.2;
// Schnorr signature verification (replaces EdDSA-Poseidon). Matches nihilium-crypto `schnorr`:
//   c = Sponge(SCHNORR_CHALLENGE; Rx, Ry, Ax, Ay, M),  S < r,  S·G == R + c·A,  A and R in the subgroup, A != O.
// c is decomposed into its canonical 255 bits, so c·A is (c mod r)·A, the same as the Rust verifier.
include "./generated/params.circom";
include "./bitify.circom";
include "./compare_const.circom";
include "./bandersnatch.circom";
include "./poseidon2.circom";

template SchnorrVerify() {
    signal input Ax;
    signal input Ay;
    signal input S;
    signal input R8x;
    signal input R8y;
    signal input M;

    component aCheck = BandersnatchSubgroupCheck();
    aCheck.x <== Ax;
    aCheck.y <== Ay;
    component aNotId = BandersnatchNotIdentity();
    aNotId.x <== Ax;
    component rCheck = BandersnatchSubgroupCheck();
    rCheck.x <== R8x;
    rCheck.y <== R8y;

    component h = Poseidon2Sponge(5, DOMAIN_SCHNORR_CHALLENGE());
    h.in <== [R8x, R8y, Ax, Ay, M];
    component cBits = Num2BitsStrict();
    cBits.in <== h.out;

    var NS = SUBGROUP_ORDER_BITS();
    component sBits = Num2Bits(NS);
    sBits.in <== S;
    component sRange = AssertBitsLessThan(NS, SUBGROUP_ORDER());
    sRange.in <== sBits.out;

    component sG = BandersnatchMulFix(NS);
    sG.in <== sBits.out;
    component cA = BandersnatchMulAny(FIELD_BITS());
    cA.in <== cBits.out;
    cA.x <== Ax;
    cA.y <== Ay;
    component rhs = BandersnatchAdd();
    rhs.x1 <== R8x;
    rhs.y1 <== R8y;
    rhs.x2 <== cA.xout;
    rhs.y2 <== cA.yout;
    sG.xout === rhs.xout;
    sG.yout === rhs.yout;
}
