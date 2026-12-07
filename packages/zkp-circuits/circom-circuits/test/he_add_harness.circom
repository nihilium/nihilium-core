pragma circom 2.1.2;
include "he_add.circom";
include "bandersnatch.circom";

// HomomorphicAdd with the subgroup checks the core circuit performs on its inputs.
template HeAddHarness() {
    signal input input_add;
    signal input publicKey[2];
    signal input nonceKey_add[8];
    signal input point_org[16];
    signal input ephemeralKey_org[16];
    signal output point_he[16];
    signal output ephemeralKey_he[16];
    component pk = BandersnatchSubgroupCheck();
    pk.x <== publicKey[0];
    pk.y <== publicKey[1];
    component pkNotId = BandersnatchNotIdentity();
    pkNotId.x <== publicKey[0];
    component pc[8];
    component ec[8];
    for (var i = 0; i < 8; i++) {
        pc[i] = BandersnatchSubgroupCheck();
        pc[i].x <== point_org[2 * i];
        pc[i].y <== point_org[2 * i + 1];
        ec[i] = BandersnatchSubgroupCheck();
        ec[i].x <== ephemeralKey_org[2 * i];
        ec[i].y <== ephemeralKey_org[2 * i + 1];
    }
    component he = HomomorphicAdd(31, 8);
    he.input_add <== input_add;
    he.publicKey <== publicKey;
    he.nonceKey_add <== nonceKey_add;
    he.point_org <== point_org;
    he.ephemeralKey_org <== ephemeralKey_org;
    point_he <== he.point_he;
    ephemeralKey_he <== he.ephemeralKey_he;
}

component main = HeAddHarness();
