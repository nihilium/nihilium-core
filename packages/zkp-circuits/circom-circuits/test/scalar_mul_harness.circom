pragma circom 2.1.2;
include "bandersnatch.circom";
include "bitify.circom";

// fixed = k·G, var = k·P (P subgroup-checked), sum = P + Q, dbl = 2·P.
template ScalarMulHarness() {
    signal input k;
    signal input px;
    signal input py;
    signal input qx;
    signal input qy;
    signal output fixed[2];
    signal output var_[2];
    signal output sum[2];
    signal output dbl[2];
    component pc = BandersnatchSubgroupCheck();
    pc.x <== px;
    pc.y <== py;
    component qc = BandersnatchSubgroupCheck();
    qc.x <== qx;
    qc.y <== qy;
    component kb = Num2Bits(SUBGROUP_ORDER_BITS());
    kb.in <== k;
    component f = BandersnatchMulFix(SUBGROUP_ORDER_BITS());
    f.in <== kb.out;
    fixed[0] <== f.xout;
    fixed[1] <== f.yout;
    component v = BandersnatchMulAny(SUBGROUP_ORDER_BITS());
    v.in <== kb.out;
    v.x <== px;
    v.y <== py;
    var_[0] <== v.xout;
    var_[1] <== v.yout;
    component a = BandersnatchAdd();
    a.x1 <== px;
    a.y1 <== py;
    a.x2 <== qx;
    a.y2 <== qy;
    sum[0] <== a.xout;
    sum[1] <== a.yout;
    component d = BandersnatchDbl();
    d.x <== px;
    d.y <== py;
    dbl[0] <== d.xout;
    dbl[1] <== d.yout;
}

component main = ScalarMulHarness();
