pragma circom 2.1.2;
include "bitify.circom";
include "compare_const.circom";

// bits = canonical 255-bit decomposition of v; lt_r = (s < r) for a 253-bit s.
template StrictBitsHarness() {
    signal input v;
    signal input s;
    signal output bits[255];
    signal output lt_r;
    component nb = Num2BitsStrict();
    nb.in <== v;
    bits <== nb.out;
    component sb = Num2Bits(SUBGROUP_ORDER_BITS());
    sb.in <== s;
    component c = BitsCompareConst(SUBGROUP_ORDER_BITS(), SUBGROUP_ORDER());
    c.in <== sb.out;
    lt_r <== c.lt;
}

component main = StrictBitsHarness();
