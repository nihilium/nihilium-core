pragma circom 2.1.2;
// Poseidon2 (HorizenLabs BLS12-381 instance, t = 3) and the Nihilium `p2-sponge-v1` sponge. Constants come from
// params/hash/poseidon2/... through the generated params.circom. MIT; matches nihilium-crypto exactly.
include "./generated/params.circom";

template Poseidon2Sbox() {
    signal input in;
    signal output out;
    signal x2 <== in * in;
    signal x4 <== x2 * x2;
    out <== x4 * in;
}

template Poseidon2Permutation() {
    assert(P2_T() == 3);
    signal input in[3];
    signal output out[3];
    var RF = P2_ROUNDS_F();
    var RP = P2_ROUNDS_P();
    var rc[192] = P2_RC();
    var diag[3] = P2_DIAG_M_1();
    var s[3];
    // initial external layer: circ(2, 1, 1)
    var t = in[0] + in[1] + in[2];
    s[0] = in[0] + t;
    s[1] = in[1] + t;
    s[2] = in[2] + t;
    component full[RF][3];
    component part[RP];
    var fr = 0;
    for (var r = 0; r < RF + RP; r++) {
        if (r < RF \ 2 || r >= RF \ 2 + RP) {
            for (var j = 0; j < 3; j++) {
                full[fr][j] = Poseidon2Sbox();
                full[fr][j].in <== s[j] + rc[3 * r + j];
                s[j] = full[fr][j].out;
            }
            fr++;
            t = s[0] + s[1] + s[2];
            s[0] = s[0] + t;
            s[1] = s[1] + t;
            s[2] = s[2] + t;
        } else {
            var p = r - RF \ 2;
            part[p] = Poseidon2Sbox();
            part[p].in <== s[0] + rc[3 * r];
            s[0] = part[p].out;
            t = s[0] + s[1] + s[2];
            s[0] = s[0] * diag[0] + t;
            s[1] = s[1] * diag[1] + t;
            s[2] = s[2] * diag[2] + t;
        }
    }
    out[0] <== s[0];
    out[1] <== s[1];
    out[2] <== s[2];
}

// p2-sponge-v1: state [0, 0, SUITE_ID·2^128 + domain·2^64 + n], absorb two inputs per permutation by addition,
// output s0. Inputs are field elements, canonical by construction.
template Poseidon2Sponge(n, domain) {
    assert(n > 0);
    signal input in[n];
    signal output out;
    var blocks = (n + 1) \ 2;
    var s0 = 0;
    var s1 = 0;
    var s2 = SUITE_ID() * (2 ** 128) + domain * (2 ** 64) + n;
    component perm[blocks];
    for (var b = 0; b < blocks; b++) {
        s0 = s0 + in[2 * b];
        if (2 * b + 1 < n) {
            s1 = s1 + in[2 * b + 1];
        }
        perm[b] = Poseidon2Permutation();
        perm[b].in[0] <== s0;
        perm[b].in[1] <== s1;
        perm[b].in[2] <== s2;
        s0 = perm[b].out[0];
        s1 = perm[b].out[1];
        s2 = perm[b].out[2];
    }
    out <== s0;
}
