// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ParamSet, ML_DSA_44, ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";

// Signatures made in Node by the noble post-quantum library (scripts/mldsa-fixtures.mjs) checked by the
// Solidity verifier: both the full path and the precomputed-key path. Run before any product code.
contract CrossImplTest is Test {
    MLDSAKeyFactory factory;
    MLDSAVerifier verifier;
    string json;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        verifier = new MLDSAVerifier(address(factory));
        json = vm.readFile("test/fixtures/mldsa.json");
    }

    function _b(string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, key);
    }

    function _check(string memory p, ParamSet set) internal {
        bytes memory pk = _b(string.concat(p, ".publicKey"));
        bytes memory digest = _b(string.concat(p, ".digest"));
        assertEq(keccak256(pk), vm.parseJsonBytes32(json, string.concat(p, ".publicKeyHash")), "pk hash");

        // Full path (key not precomputed).
        assertTrue(verifier.verify(set, pk, digest, _b(string.concat(p, ".sigDeterministic"))), "det sig");
        assertTrue(verifier.verify(set, pk, digest, _b(string.concat(p, ".sigHedged"))), "hedged sig");
        assertFalse(verifier.verify(set, pk, digest, _b(string.concat(p, ".sigTampered"))), "tampered sig");
        assertFalse(verifier.verify(set, pk, _b(string.concat(p, ".otherDigest")), _b(string.concat(p, ".sigDeterministic"))), "other msg");
        assertFalse(verifier.verify(set, _b(string.concat(p, ".otherPublicKey")), digest, _b(string.concat(p, ".sigDeterministic"))), "other key");
        // A signature made with a non-empty context must not pass the empty-context verifier.
        assertFalse(verifier.verify(set, pk, digest, _b(string.concat(p, ".sigWithContext"))), "context sig");

        // Precomputed path: the same answers after registerA + registerT.
        factory.registerA(set, pk);
        factory.registerT(set, pk);
        bytes32 h = keccak256(pk);
        assertTrue(factory.isRegistered(set, h), "registered");
        assertTrue(factory.verify(set, h, digest, _b(string.concat(p, ".sigDeterministic"))), "fast det");
        assertTrue(factory.verify(set, h, digest, _b(string.concat(p, ".sigHedged"))), "fast hedged");
        assertFalse(factory.verify(set, h, digest, _b(string.concat(p, ".sigTampered"))), "fast tampered");
        assertFalse(factory.verify(set, h, _b(string.concat(p, ".otherDigest")), _b(string.concat(p, ".sigDeterministic"))), "fast other");
        assertTrue(verifier.verify(set, pk, digest, _b(string.concat(p, ".sigDeterministic"))), "verifier fast path");
    }

    function test_noble_mldsa65_matches_solidity() public {
        _check(".mldsa65", ML_DSA_65);
    }

    function test_noble_mldsa44_matches_solidity() public {
        _check(".mldsa44", ML_DSA_44);
    }

    function test_key_under_wrong_set_is_false() public {
        bytes memory pk = _b(".mldsa65.publicKey");
        assertFalse(verifier.verify(ML_DSA_44, pk, _b(".mldsa65.digest"), _b(".mldsa65.sigDeterministic")));
    }
}
