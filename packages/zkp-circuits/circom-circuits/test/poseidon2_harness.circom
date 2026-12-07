pragma circom 2.1.2;
include "poseidon2.circom";

// Permutation plus one sponge per (n, domain) shape that the protocol uses.
template Poseidon2Harness() {
    signal input perm_in[3];
    signal output perm_out[3];
    signal input in1[1];
    signal input in2[2];
    signal input in3[3];
    signal input in5[5];
    signal input in8[8];
    signal input in16[16];
    signal output out1;
    signal output out2;
    signal output out3;
    signal output out5;
    signal output out8;
    signal output out16;
    component p = Poseidon2Permutation();
    p.in <== perm_in;
    perm_out <== p.out;
    component h1 = Poseidon2Sponge(1, DOMAIN_SEVERED_COMMIT());
    h1.in <== in1;
    out1 <== h1.out;
    component h2 = Poseidon2Sponge(2, DOMAIN_METADATA_COMMIT());
    h2.in <== in2;
    out2 <== h2.out;
    component h3 = Poseidon2Sponge(3, DOMAIN_USER_PREIMAGE());
    h3.in <== in3;
    out3 <== h3.out;
    component h5 = Poseidon2Sponge(5, DOMAIN_SCHNORR_CHALLENGE());
    h5.in <== in5;
    out5 <== h5.out;
    component h8 = Poseidon2Sponge(8, DOMAIN_SEAL_MESSAGE());
    h8.in <== in8;
    out8 <== h8.out;
    component h16 = Poseidon2Sponge(16, DOMAIN_CT_POINTS());
    h16.in <== in16;
    out16 <== h16.out;
}

component main = Poseidon2Harness();
