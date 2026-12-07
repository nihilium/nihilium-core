pragma circom 2.1.2;
// The opening proof. The client proves that it took the processor's signed seal response (an ElGamal ciphertext of
// the processor's key share, under the processor's HE key) and homomorphically added an encryption of
// input_add + metadata_root to it, and that the combined public key is cpk + input_add·G.
//
// Reference implementation (witness input and expected public signals): nihilium-crypto `circuit_inputs`.
// Every point that comes from outside is checked to be in the prime-order subgroup, which BandersnatchAdd needs to
// be sound; the signing key and the HE key must also not be the identity.
include "generated/params.circom";
include "bitify.circom";
include "bandersnatch.circom";
include "poseidon2.circom";
include "schnorr.circom";
include "he_add.circom";

template NihiliumCore(bits_per_chunk, num_chunks) {
    var NP = num_chunks * 2;
    // input_add and metadata_root each stay below 2^(message bits - 1), so their sum fits the HE message.
    var VALUE_BITS = bits_per_chunk * num_chunks - 1;

    // Processor signing key and its Schnorr signature over the seal message
    signal input Ax;
    signal input Ay;
    signal input S;
    signal input R8x;
    signal input R8y;

    // Processor HE key and the nonces of the added encryption
    signal input publicKey[2];
    signal input nonceKey_add[num_chunks];

    // The processor's ciphertext (flattened [x0, y0, x1, y1, ...])
    signal input point_org[NP];
    signal input ephemeralKey_org[NP];

    signal input severed_commit_preimage;
    signal input severed_random_value;
    signal input unseal_condition_root;
    signal input input_add;
    signal input metadata_root;
    signal input corresponding_public_key[2];

    // Public signals 0..10 (order is part of the protocol: ChainedProofV2, SlashingAuthority, the processor)
    signal output reveal_value;
    signal output unseal_condition_root_commit;
    signal output metadata_root_hash;
    signal output hashedEphemeralKeys;
    signal output hashedPoints;
    signal output publicKey_validated[2];
    signal output publicKeyHe_validated[2];
    signal output newCombinedPublicKey[2];

    // ---- untrusted points
    component heCheck = BandersnatchSubgroupCheck();
    heCheck.x <== publicKey[0];
    heCheck.y <== publicKey[1];
    component heNotId = BandersnatchNotIdentity();
    heNotId.x <== publicKey[0];
    component cpkCheck = BandersnatchSubgroupCheck();
    cpkCheck.x <== corresponding_public_key[0];
    cpkCheck.y <== corresponding_public_key[1];
    component pointCheck[num_chunks];
    component ephCheck[num_chunks];
    for (var i = 0; i < num_chunks; i++) {
        pointCheck[i] = BandersnatchSubgroupCheck();
        pointCheck[i].x <== point_org[2 * i];
        pointCheck[i].y <== point_org[2 * i + 1];
        ephCheck[i] = BandersnatchSubgroupCheck();
        ephCheck[i].x <== ephemeralKey_org[2 * i];
        ephCheck[i].y <== ephemeralKey_org[2 * i + 1];
    }

    // ---- value ranges
    component addBits = Num2Bits(VALUE_BITS);
    addBits.in <== input_add;
    component metaBits = Num2Bits(VALUE_BITS);
    metaBits.in <== metadata_root;

    // ---- the signed seal message
    component hPointsOrg = Poseidon2Sponge(NP, DOMAIN_CT_POINTS());
    hPointsOrg.in <== point_org;
    component hEphOrg = Poseidon2Sponge(NP, DOMAIN_CT_EPHEMERAL());
    hEphOrg.in <== ephemeralKey_org;
    component severed = Poseidon2Sponge(1, DOMAIN_SEVERED_COMMIT());
    severed.in <== [severed_commit_preimage];
    component metadataCommit = Poseidon2Sponge(2, DOMAIN_METADATA_COMMIT());
    metadataCommit.in <== [metadata_root, severed_commit_preimage];
    component unsealRootCommit = Poseidon2Sponge(2, DOMAIN_UNSEAL_ROOT_COMMIT());
    unsealRootCommit.in <== [unseal_condition_root, severed.out];
    component message = Poseidon2Sponge(8, DOMAIN_SEAL_MESSAGE());
    message.in <== [
        hPointsOrg.out,
        hEphOrg.out,
        corresponding_public_key[0],
        corresponding_public_key[1],
        severed.out,
        metadataCommit.out,
        unsealRootCommit.out,
        severed_random_value
    ];

    component sig = SchnorrVerify();
    sig.Ax <== Ax;
    sig.Ay <== Ay;
    sig.S <== S;
    sig.R8x <== R8x;
    sig.R8y <== R8y;
    sig.M <== message.out;

    // ---- homomorphic addition of Enc(input_add + metadata_root)
    component he = HomomorphicAdd(bits_per_chunk, num_chunks);
    he.input_add <== input_add + metadata_root;
    he.publicKey <== publicKey;
    he.nonceKey_add <== nonceKey_add;
    he.point_org <== point_org;
    he.ephemeralKey_org <== ephemeralKey_org;

    component hEphHe = Poseidon2Sponge(NP, DOMAIN_CT_EPHEMERAL());
    hEphHe.in <== he.ephemeralKey_he;
    component hPointsHe = Poseidon2Sponge(NP, DOMAIN_CT_POINTS());
    hPointsHe.in <== he.point_he;

    // ---- combined public key: cpk + input_add·G
    component addG = BandersnatchMulFix(VALUE_BITS);
    addG.in <== addBits.out;
    component combined = BandersnatchAdd();
    combined.x1 <== corresponding_public_key[0];
    combined.y1 <== corresponding_public_key[1];
    combined.x2 <== addG.xout;
    combined.y2 <== addG.yout;

    // ---- outputs
    component reveal = Poseidon2Sponge(2, DOMAIN_REVEAL_VALUE());
    reveal.in <== [severed_commit_preimage, severed_random_value];
    reveal_value <== reveal.out;
    unseal_condition_root_commit <== unseal_condition_root;
    component metaHash = Poseidon2Sponge(1, DOMAIN_METADATA_ROOT());
    metaHash.in <== [metadata_root];
    metadata_root_hash <== metaHash.out;
    hashedEphemeralKeys <== hEphHe.out;
    hashedPoints <== hPointsHe.out;
    publicKey_validated[0] <== Ax;
    publicKey_validated[1] <== Ay;
    publicKeyHe_validated[0] <== publicKey[0];
    publicKeyHe_validated[1] <== publicKey[1];
    newCombinedPublicKey[0] <== combined.xout;
    newCombinedPublicKey[1] <== combined.yout;
}
