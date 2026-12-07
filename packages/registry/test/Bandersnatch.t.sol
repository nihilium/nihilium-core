// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {Bandersnatch} from "../contracts/src/lib/Bandersnatch.sol";

/// @dev Exposes the library; deployed at a vector's registry address so verifyPoK sees the right address(this).
contract BandersnatchHarness {
    function isOnCurve(uint256 x, uint256 y) external pure returns (bool) {
        return Bandersnatch.isOnCurve(x, y);
    }

    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2) external pure returns (Bandersnatch.Ext memory) {
        return Bandersnatch.add(Bandersnatch.fromAffine(x1, y1), Bandersnatch.fromAffine(x2, y2));
    }

    function dbl(uint256 x, uint256 y) external pure returns (Bandersnatch.Ext memory) {
        return Bandersnatch.dbl(Bandersnatch.fromAffine(x, y));
    }

    function eqAffine(Bandersnatch.Ext memory p, uint256 x, uint256 y) external pure returns (bool) {
        return Bandersnatch.eqAffine(p, x, y);
    }

    function mulAdd(uint256 u, uint256 qx, uint256 qy, uint256 v) external pure returns (Bandersnatch.Ext memory) {
        return Bandersnatch.mulAdd(u, Bandersnatch.fromAffine(qx, qy), v);
    }

    function pokChallenge(
        address registry,
        address sender,
        uint256 keyType,
        uint256 kx,
        uint256 ky,
        uint256 rx,
        uint256 ry
    ) external view returns (uint256) {
        return Bandersnatch.pokChallenge(registry, sender, keyType, kx, ky, rx, ry);
    }

    function verifyPoK(
        address sender,
        uint256 keyType,
        uint256[8] calldata a // keyX, keyY, Rx, Ry, s, Qx, Qy, unused
    ) external view returns (bool ok, uint256 gasUsed) {
        uint256 g = gasleft();
        ok = Bandersnatch.verifyPoK(sender, keyType, a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
        gasUsed = g - gasleft();
    }
}

/// @notice Bandersnatch.sol against the golden vectors from crypto-rs (params/vectors).
contract BandersnatchTest is Test {
    BandersnatchHarness internal h;
    string internal curve;
    string internal pok;

    function setUp() public {
        h = new BandersnatchHarness();
        curve = vm.readFile(string.concat(vm.projectRoot(), "/../../params/vectors/curve.json"));
        pok = vm.readFile(string.concat(vm.projectRoot(), "/../../params/vectors/pok.json"));
    }

    function _u(string memory json, string memory key) internal pure returns (uint256) {
        return vm.parseUint(vm.parseJsonString(json, key));
    }

    function _pt(string memory json, string memory key) internal pure returns (uint256 x, uint256 y) {
        x = _u(json, string.concat(key, "[0]"));
        y = _u(json, string.concat(key, "[1]"));
    }

    function test_constants() public pure {
        assertEq(Bandersnatch.TWO256_MOD_R, mulmod(2 ** 255, 2, Bandersnatch.R), "2^256 mod r");
        assertTrue(Bandersnatch.R < 2 ** 253 && Bandersnatch.R >= 2 ** 252, "r has 253 bits");
        assertTrue(Bandersnatch.isOnCurve(Bandersnatch.GX, Bandersnatch.GY), "G on curve");
    }

    function test_onCurve() public view {
        (uint256 ix, uint256 iy) = _pt(curve, ".identity");
        assertTrue(h.isOnCurve(ix, iy));
        (uint256 ox, uint256 oy) = _pt(curve, ".off_curve");
        assertFalse(h.isOnCurve(ox, oy), "off-curve point");
        // non-subgroup points are on the curve: onCurve alone is not a subgroup check
        (uint256 nx, uint256 ny) = _pt(curve, ".non_subgroup[0]");
        assertTrue(h.isOnCurve(nx, ny));
        // non-canonical coordinates are refused, so a key cannot be registered twice under aliased ids
        assertFalse(h.isOnCurve(Bandersnatch.GX + Bandersnatch.P, Bandersnatch.GY), "x + p");
        assertFalse(h.isOnCurve(Bandersnatch.GX, Bandersnatch.GY + Bandersnatch.P), "y + p");
    }

    function test_add_and_double_match_vectors() public view {
        for (uint256 i = 0; i < 4; i++) {
            string memory k = string.concat(".add[", vm.toString(i), "]");
            (uint256 px, uint256 py) = _pt(curve, string.concat(k, ".p"));
            (uint256 qx, uint256 qy) = _pt(curve, string.concat(k, ".q"));
            (uint256 sx, uint256 sy) = _pt(curve, string.concat(k, ".sum"));
            (uint256 dx, uint256 dy) = _pt(curve, string.concat(k, ".double_p"));
            assertTrue(h.eqAffine(h.add(px, py, qx, qy), sx, sy), "p + q");
            assertTrue(h.eqAffine(h.dbl(px, py), dx, dy), "2p");
            assertTrue(h.eqAffine(h.add(px, py, px, py), dx, dy), "p + p");
        }
    }

    function test_scalar_mul_and_quarter_match_vectors() public view {
        for (uint256 i = 0; i < 6; i++) {
            string memory k = string.concat(".scalar_mul[", vm.toString(i), "]");
            uint256 s = _u(curve, string.concat(k, ".k"));
            (uint256 px, uint256 py) = _pt(curve, string.concat(k, ".point"));
            (uint256 qx, uint256 qy) = _pt(curve, string.concat(k, ".quarter"));
            assertTrue(h.eqAffine(h.mulAdd(s, 0, 1, 0), px, py), "k*G via the G lane");
            assertTrue(h.eqAffine(h.mulAdd(0, Bandersnatch.GX, Bandersnatch.GY, s), px, py), "k*G via the Q lane");
            Bandersnatch.Ext memory four = h.dbl(qx, qy);
            assertTrue(h.eqAffine(Bandersnatch.dbl(four), px, py), "4 * quarter == point");
        }
    }

    function test_order() public view {
        assertTrue(h.eqAffine(h.mulAdd(Bandersnatch.R, 0, 1, 0), 0, 1), "r*G == O");
        assertTrue(h.eqAffine(h.mulAdd(1, Bandersnatch.GX, Bandersnatch.GY, Bandersnatch.R - 1), 0, 1), "G - G == O");
    }

    function test_exceptional_pair_is_detected() public view {
        // affine addition of these two (one outside the subgroup) divides by zero; extended gives Z = 0
        (uint256 px, uint256 py) = _pt(curve, ".exceptional_pair.p");
        (uint256 qx, uint256 qy) = _pt(curve, ".exceptional_pair.q");
        assertEq(h.add(px, py, qx, qy).z, 0);
        assertFalse(h.eqAffine(h.add(px, py, qx, qy), 0, 1));
    }

    function test_pok_vectors() public {
        for (uint256 i = 0; i < 2; i++) {
            string memory k = string.concat(".cases[", vm.toString(i), "]");
            vm.chainId(_u(pok, string.concat(k, ".chain_id")));
            address registry = vm.parseJsonAddress(pok, string.concat(k, ".registry"));
            address sender = vm.parseJsonAddress(pok, string.concat(k, ".sender"));
            uint256 keyType = vm.parseJsonUint(pok, string.concat(k, ".key_type"));
            uint256[8] memory a;
            (a[0], a[1]) = _pt(pok, string.concat(k, ".key"));
            (a[2], a[3]) = _pt(pok, string.concat(k, ".R"));
            a[4] = _u(pok, string.concat(k, ".s"));
            (a[5], a[6]) = _pt(pok, string.concat(k, ".Q"));

            assertEq(
                h.pokChallenge(registry, sender, keyType, a[0], a[1], a[2], a[3]),
                _u(pok, string.concat(k, ".challenge")),
                "challenge"
            );
            deployCodeTo("Bandersnatch.t.sol:BandersnatchHarness", registry);
            BandersnatchHarness atRegistry = BandersnatchHarness(registry);
            (bool ok, uint256 gasUsed) = atRegistry.verifyPoK(sender, keyType, a);
            assertTrue(ok, "vector verifies");
            console.log("verifyPoK gas:", gasUsed);
            // the same proof does not verify for another sender, key type, registry or chain
            (ok,) = atRegistry.verifyPoK(address(uint160(sender) ^ 1), keyType, a);
            assertFalse(ok, "other sender");
            (ok,) = atRegistry.verifyPoK(sender, keyType ^ 1, a);
            assertFalse(ok, "other key type");
            (ok,) = h.verifyPoK(sender, keyType, a);
            assertFalse(ok, "other registry");
            vm.chainId(1);
            (ok,) = atRegistry.verifyPoK(sender, keyType, a);
            assertFalse(ok, "other chain");
        }
    }
}
