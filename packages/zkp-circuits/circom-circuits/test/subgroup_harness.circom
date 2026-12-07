pragma circom 2.1.2;
include "bandersnatch.circom";

template SubgroupHarness() {
    signal input x;
    signal input y;
    component c = BandersnatchSubgroupCheck();
    c.x <== x;
    c.y <== y;
}

component main = SubgroupHarness();
