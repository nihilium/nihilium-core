pragma circom 2.1.2;
// Ties a public value to the hash of a private preimage. tied_hash is the low 248 bits of
// Sponge(HASH_TIE; pre_image), so it also fits the BN254 scalar field the ZKEmail circuits use for the email subject.
// The sponge output is decomposed into its canonical bits (Num2BitsStrict), so the truncation is unique.
// Reference: nihilium-crypto `circuit_inputs::hash_tie`.
include "generated/params.circom";
include "bitify.circom";
include "poseidon2.circom";

template HashTie() {
    signal input tied_value_input;
    signal input pre_image;

    signal output tied_hash;
    signal output tied_value;

    component h = Poseidon2Sponge(1, DOMAIN_HASH_TIE());
    h.in <== [pre_image];
    component bits = Num2BitsStrict();
    bits.in <== h.out;
    component low = Bits2Num(248);
    for (var i = 0; i < 248; i++) {
        low.in[i] <== bits.out[i];
    }
    tied_hash <== low.out;
    tied_value <== tied_value_input;
}
