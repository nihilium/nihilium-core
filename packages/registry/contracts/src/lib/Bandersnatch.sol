// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@nihilium/core/contracts/lib/generated/NihiliumParams.sol";

/// @title Bandersnatch
/// @notice Bandersnatch (twisted Edwards over BLS12-381 Fr, a = -5) arithmetic for registry key checks, and the
///         registry proof of possession. Mirrors crypto-rs `pok::verify`: the same checks, in the same order.
///
///         Points are handled in extended coordinates (X : Y : Z : T), x = X/Z, y = Y/Z, xy = T/Z, so a scalar
///         multiplication needs no inversion; results are compared with affine points by cross-multiplication.
///
///         The addition formula is incomplete on Bandersnatch (a and d are both non-squares), but it only fails
///         when an input lies outside the prime-order subgroup. Every point this library adds is in the subgroup:
///         G, and a key that has passed the 4·Q check. Doubling never fails.
library Bandersnatch {
    uint256 internal constant P = NihiliumParams.FIELD_MODULUS;
    uint256 internal constant A = NihiliumParams.CURVE_A;
    uint256 internal constant D = NihiliumParams.CURVE_D;
    uint256 internal constant R = NihiliumParams.SUBGROUP_ORDER;
    uint256 internal constant GX = NihiliumParams.GENERATOR_X;
    uint256 internal constant GY = NihiliumParams.GENERATOR_Y;
    /// @dev 2^256 mod R, for the wide (512-bit) reduction of the challenge. Checked in Bandersnatch.t.sol.
    uint256 internal constant TWO256_MOD_R =
        10920338887063814464675503992315976178796737518116002025166357554075628257528;
    /// @dev Bit length of R.
    uint256 internal constant R_BITS = 253;

    struct Ext {
        uint256 x;
        uint256 y;
        uint256 z;
        uint256 t;
    }

    // ------------------------------------------------------------------------------------------- affine checks

    /// @notice Canonical coordinates (< P) satisfying a·x² + y² = 1 + d·x²·y².
    function isOnCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P || y >= P) return false;
        uint256 x2 = mulmod(x, x, P);
        uint256 y2 = mulmod(y, y, P);
        uint256 lhs = addmod(mulmod(A, x2, P), y2, P);
        uint256 rhs = addmod(1, mulmod(D, mulmod(x2, y2, P), P), P);
        return lhs == rhs;
    }

    function isIdentity(uint256 x, uint256 y) internal pure returns (bool) {
        return x == 0 && y == 1;
    }

    // ------------------------------------------------------------------------------------------- extended ops

    function fromAffine(uint256 x, uint256 y) internal pure returns (Ext memory) {
        return Ext(x, y, 1, mulmod(x, y, P));
    }

    function identity() internal pure returns (Ext memory) {
        return Ext(0, 1, 1, 0);
    }

    /// @dev add-2008-hwcd (general a): 9M + 1·d + 1·a.
    function add(Ext memory p1, Ext memory p2) internal pure returns (Ext memory r) {
        uint256 a_ = mulmod(p1.x, p2.x, P);
        uint256 b_ = mulmod(p1.y, p2.y, P);
        uint256 c_ = mulmod(mulmod(p1.t, D, P), p2.t, P);
        uint256 d_ = mulmod(p1.z, p2.z, P);
        uint256 e_ = addmod(
            mulmod(addmod(p1.x, p1.y, P), addmod(p2.x, p2.y, P), P),
            P - addmod(a_, b_, P),
            P
        );
        uint256 f_ = addmod(d_, P - c_, P);
        uint256 g_ = addmod(d_, c_, P);
        uint256 h_ = addmod(b_, P - mulmod(A, a_, P), P);
        r.x = mulmod(e_, f_, P);
        r.y = mulmod(g_, h_, P);
        r.t = mulmod(e_, h_, P);
        r.z = mulmod(f_, g_, P);
    }

    /// @dev dbl-2008-hwcd (general a): 4M + 4S + 1·a. Complete on Bandersnatch.
    function dbl(Ext memory p1) internal pure returns (Ext memory r) {
        uint256 a_ = mulmod(p1.x, p1.x, P);
        uint256 b_ = mulmod(p1.y, p1.y, P);
        uint256 c_ = mulmod(2, mulmod(p1.z, p1.z, P), P);
        uint256 d_ = mulmod(A, a_, P);
        uint256 s_ = addmod(p1.x, p1.y, P);
        uint256 e_ = addmod(mulmod(s_, s_, P), P - addmod(a_, b_, P), P);
        uint256 g_ = addmod(d_, b_, P);
        uint256 f_ = addmod(g_, P - c_, P);
        uint256 h_ = addmod(d_, P - b_, P);
        r.x = mulmod(e_, f_, P);
        r.y = mulmod(g_, h_, P);
        r.t = mulmod(e_, h_, P);
        r.z = mulmod(f_, g_, P);
    }

    /// @notice Whether the extended point equals the affine point (x, y).
    function eqAffine(Ext memory p1, uint256 x, uint256 y) internal pure returns (bool) {
        return p1.z != 0 && mulmod(x, p1.z, P) == p1.x && mulmod(y, p1.z, P) == p1.y;
    }

    /// @notice u·G + v·Q by a joint double-and-add (Shamir's trick). u, v < 2^253; Q in the subgroup.
    function mulAdd(uint256 u, Ext memory q, uint256 v) internal pure returns (Ext memory acc) {
        Ext memory g = fromAffine(GX, GY);
        Ext memory gq = add(g, q);
        acc = identity();
        for (uint256 i = R_BITS; i > 0; ) {
            unchecked { --i; }
            acc = dbl(acc);
            uint256 bu = (u >> i) & 1;
            uint256 bv = (v >> i) & 1;
            if (bu == 1 && bv == 1) acc = add(acc, gq);
            else if (bu == 1) acc = add(acc, g);
            else if (bv == 1) acc = add(acc, q);
        }
    }

    // ------------------------------------------------------------------------------------------- registry PoK

    /// @notice The PoK challenge: (keccak(… , 0) · 2^256 + keccak(… , 1)) mod R over
    ///         abi.encode(TAG, SUITE_ID, chainid, registry, sender, keyType, keyX, keyY, Rx, Ry, i).
    function pokChallenge(
        address registry,
        address sender,
        uint256 keyType,
        uint256 keyX,
        uint256 keyY,
        uint256 rx,
        uint256 ry
    ) internal view returns (uint256) {
        bytes32 tag = NihiliumParams.TAG_REGISTRY_POK;
        uint256 h0 = uint256(keccak256(abi.encode(
            tag, NihiliumParams.SUITE_ID, block.chainid, registry, sender, keyType, keyX, keyY, rx, ry, uint256(0)
        )));
        uint256 h1 = uint256(keccak256(abi.encode(
            tag, NihiliumParams.SUITE_ID, block.chainid, registry, sender, keyType, keyX, keyY, rx, ry, uint256(1)
        )));
        return addmod(mulmod(h0 % R, TWO256_MOD_R, R), h1 % R, R);
    }

    /// @notice Verify a proof of possession of the secret scalar of `key`, bound to this chain, the calling
    ///         registry (`address(this)`), `sender` and `keyType`.
    ///
    ///         Checks: key, Q and R on the curve; 4·Q == key (so the key is in the prime-order subgroup);
    ///         key != identity; s < R; s·G − c·key == R.
    function verifyPoK(
        address sender,
        uint256 keyType,
        uint256 keyX,
        uint256 keyY,
        uint256 rx,
        uint256 ry,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) internal view returns (bool) {
        if (!isOnCurve(keyX, keyY) || !isOnCurve(qx, qy) || !isOnCurve(rx, ry)) return false;
        if (!eqAffine(dbl(dbl(fromAffine(qx, qy))), keyX, keyY)) return false;
        if (isIdentity(keyX, keyY)) return false;
        if (s >= R) return false;
        uint256 c = pokChallenge(address(this), sender, keyType, keyX, keyY, rx, ry);
        // −key = (−x, y); c·(−key) = −c·key.
        Ext memory negKey = fromAffine(keyX == 0 ? 0 : P - keyX, keyY);
        return eqAffine(mulAdd(s, negKey, c), rx, ry);
    }
}
