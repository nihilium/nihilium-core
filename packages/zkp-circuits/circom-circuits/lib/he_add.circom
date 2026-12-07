pragma circom 2.1.2;
// Homomorphic addition of an in-circuit encryption of `input_add` (below 2^(bits_per_chunk·num_chunks)) to an
// existing chunked ciphertext. The caller must subgroup-check publicKey and every point_org / ephemeralKey_org
// point (BandersnatchAdd is only sound on subgroup points).
include "./generated/params.circom";
include "./bitify.circom";
include "./bandersnatch.circom";
include "./elgamal.circom";

template HomomorphicAdd(bits_per_chunk, num_chunks) {
    signal input input_add;
    signal input publicKey[2];
    signal input nonceKey_add[num_chunks];
    signal input point_org[num_chunks * 2];
    signal input ephemeralKey_org[num_chunks * 2];
    signal output ephemeralKey_he[num_chunks * 2];
    signal output point_he[num_chunks * 2];

    var NS = SUBGROUP_ORDER_BITS();
    component bits = Num2Bits(bits_per_chunk * num_chunks);
    bits.in <== input_add;
    component nonceBits[num_chunks];
    component enc[num_chunks];
    component addPoint[num_chunks];
    component addEph[num_chunks];
    for (var i = 0; i < num_chunks; i++) {
        nonceBits[i] = Num2Bits(NS);
        nonceBits[i].in <== nonceKey_add[i];
        enc[i] = ElGamalEncryptChunk(bits_per_chunk);
        for (var b = 0; b < bits_per_chunk; b++) {
            enc[i].m[b] <== bits.out[i * bits_per_chunk + b];
        }
        enc[i].nonce <== nonceBits[i].out;
        enc[i].pkx <== publicKey[0];
        enc[i].pky <== publicKey[1];

        addPoint[i] = BandersnatchAdd();
        addPoint[i].x1 <== enc[i].cx;
        addPoint[i].y1 <== enc[i].cy;
        addPoint[i].x2 <== point_org[2 * i];
        addPoint[i].y2 <== point_org[2 * i + 1];
        point_he[2 * i] <== addPoint[i].xout;
        point_he[2 * i + 1] <== addPoint[i].yout;

        addEph[i] = BandersnatchAdd();
        addEph[i].x1 <== enc[i].ephx;
        addEph[i].y1 <== enc[i].ephy;
        addEph[i].x2 <== ephemeralKey_org[2 * i];
        addEph[i].y2 <== ephemeralKey_org[2 * i + 1];
        ephemeralKey_he[2 * i] <== addEph[i].xout;
        ephemeralKey_he[2 * i + 1] <== addEph[i].yout;
    }
}
