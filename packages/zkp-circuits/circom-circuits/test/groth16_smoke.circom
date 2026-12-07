pragma circom 2.1.2;
// Small end-to-end circuit for the prover / verifier pipeline: public hash of a private preimage and the public
// key of a private scalar, plus a public input that is passed through.
include "poseidon2.circom";
include "bandersnatch.circom";
include "bitify.circom";

template Groth16Smoke() {
    signal input secret;
    signal input sk;
    signal input tag;
    signal output digest;
    signal output pk[2];
    signal output tag_out;
    component h = Poseidon2Sponge(1, DOMAIN_SEVERED_COMMIT());
    h.in <== [secret];
    digest <== h.out;
    component b = Num2Bits(SUBGROUP_ORDER_BITS());
    b.in <== sk;
    component m = BandersnatchMulFix(SUBGROUP_ORDER_BITS());
    m.in <== b.out;
    pk[0] <== m.xout;
    pk[1] <== m.yout;
    tag_out <== tag;
}

component main { public [tag] } = Groth16Smoke();
