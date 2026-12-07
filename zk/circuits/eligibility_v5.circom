pragma circom 2.1.6;

include "../../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";
include "./templates/findHashInLeaves.circom";
include "./templates/merkleTreeVerifier11.circom";
include "./templates/matchAnyOf.circom";

// v5 prototype (holder-secret nullifier)
template MainCheck() {
    
    // === INPUTS ===

    signal input pubKey[2];         // public key (issuer) (from zkp.publicKey)
    signal input signatureR8[2];    // signature (from zkp.signature)
    signal input signatureS;
    signal input merkleRoot;        // signed merkle root (from zkp.merkleRoot)

    signal input leaves[11];

    // = Attribute disclosures =
    signal input dobSalt;
    signal input dobKey;            // "birth_date" (strToBigInt)
    signal input dobValue; 

    signal input expSalt;
    signal input expKey;
    signal input expValue;

    signal input countrySalt;
    signal input countryKey;
    signal input countryValue;
    
    signal input regionSalt;
    signal input regionKey;
    signal input regionValue;
    
    signal input districtSalt;
    signal input districtKey;
    signal input districtValue;

    // = Holder binding (private) =
    signal input holderSecret;      // sk_h, generated and kept in wallet
    signal input holderSalt;        // salt of holder_commitment claim

    // = Requirements (public) =
    signal input currentDate;       // checked on-chain
    signal input minAge;

    signal input requiredCountry;
    signal input allowedRegions[5];
    signal input allowedDistricts[5];

    // = Enable/disable flags (public) =
    signal input enableAgeCheck;    // 1 = check age, 0 = skip
    signal input enableCountryCheck;
    signal input enableRegionCheck;
    signal input enableDistrictCheck;

    // === BINDING (public) ===
    signal input electionId;        // checked on-chain
    signal input voter;

    signal output nullifier;

    // === CLAIM KEYS ===
    var BIRTH_DATE_KEY = 464737070780541271372901;
    var EXPIRY_DATE_KEY = 122670265392627131481158757;
    var COUNTRY_CODE_KEY = 30773761292701632005028144229;
    var REGION_KEY = 125779852226414;
    var DISTRICT_KEY = 7235441220320322420;
    var HOLDER_COMMITMENT_KEY = 35537473271648849011217155740225862200948; // strToBigInt("holder_commitment")

    enableAgeCheck * (enableAgeCheck - 1) === 0;
    enableCountryCheck * (enableCountryCheck - 1) === 0;
    enableRegionCheck * (enableRegionCheck - 1) === 0;
    enableDistrictCheck * (enableDistrictCheck - 1) === 0;

    enableAgeCheck * (dobKey - BIRTH_DATE_KEY) === 0;
    expKey === EXPIRY_DATE_KEY;
    enableCountryCheck * (countryKey - COUNTRY_CODE_KEY) === 0;
    enableRegionCheck * (regionKey - REGION_KEY) === 0;
    enableDistrictCheck * (districtKey - DISTRICT_KEY) === 0;


    // === ELIGIBILITY CHECKS ===

    // === Age check
    component ageCheck = GreaterEqThan(32);
    ageCheck.in[0] <== currentDate - dobValue;
    ageCheck.in[1] <== minAge * 10000;
    signal ageValid <== enableAgeCheck * ageCheck.out + (1 - enableAgeCheck);
    ageValid === 1;

    // === Expiry check
    component expCheck = LessEqThan(32);
    expCheck.in[0] <== currentDate;
    expCheck.in[1] <== expValue;
    expCheck.out === 1;

    // === Country check
    component countryMatch = IsEqual();
    countryMatch.in[0] <== countryValue;
    countryMatch.in[1] <== requiredCountry;
    signal countryValid <== enableCountryCheck * countryMatch.out + (1 - enableCountryCheck);
    countryValid === 1;

    // === Region check
    component regionMatcher = MatchAnyOf(5);
    regionMatcher.disclosedValue <== regionValue;
    regionMatcher.allowedValues <== allowedRegions;
    signal regionValid <== enableRegionCheck * regionMatcher.matched + (1 - enableRegionCheck);
    regionValid === 1;


    // === District check
    component districtMatcher = MatchAnyOf(5);
    districtMatcher.disclosedValue <== districtValue;
    districtMatcher.allowedValues <== allowedDistricts;
    signal districtValid <== enableDistrictCheck * districtMatcher.matched + (1 - enableDistrictCheck);
    districtValid === 1;


    // === MANDATORY CHECKS ===

    // 1. Verify issuer signature (over merkleRoot)
    component sigVerifier = EdDSAPoseidonVerifier();
    sigVerifier.Ax <== pubKey[0];
    sigVerifier.Ay <== pubKey[1];
    sigVerifier.S <== signatureS;
    sigVerifier.R8x <== signatureR8[0];
    sigVerifier.R8y <== signatureR8[1];
    sigVerifier.M <== merkleRoot;
    sigVerifier.enabled <== 1;

    // 2. Reconstruct merkle tree
    component merkleVerifier = MerkleTreeVerifier11();
    merkleVerifier.leaves <== leaves;
    merkleVerifier.expectedRoot <== merkleRoot;


    // === HASH CHECKS ===

    // === Age check
    component dobHasher = Poseidon(3);
    dobHasher.inputs[0] <== dobSalt;
    dobHasher.inputs[1] <== dobKey;
    dobHasher.inputs[2] <== dobValue;

    component dobHashInLeaves = HashInLeaves(11);
    dobHashInLeaves.computedHash <== dobHasher.out;
    dobHashInLeaves.leaves <== leaves;
    signal dobHashValid <== enableAgeCheck * dobHashInLeaves.found + (1 - enableAgeCheck);
    dobHashValid === 1;

    // === Expiry check
    component expHasher = Poseidon(3);
    expHasher.inputs[0] <== expSalt;
    expHasher.inputs[1] <== expKey;
    expHasher.inputs[2] <== expValue;

    component expHashInLeaves = HashInLeaves(11);
    expHashInLeaves.computedHash <== expHasher.out;
    expHashInLeaves.leaves <== leaves;
    expHashInLeaves.found === 1;

    // === Country check
    component countryHasher = Poseidon(3);
    countryHasher.inputs[0] <== countrySalt;
    countryHasher.inputs[1] <== countryKey;
    countryHasher.inputs[2] <== countryValue;

    component countryHashInLeaves = HashInLeaves(11);
    countryHashInLeaves.computedHash <== countryHasher.out;
    countryHashInLeaves.leaves <== leaves;
    signal countryHashValid <== enableCountryCheck * countryHashInLeaves.found + (1 - enableCountryCheck);
    countryHashValid === 1;

    // === Region check
    component regionHasher = Poseidon(3);
    regionHasher.inputs[0] <== regionSalt;
    regionHasher.inputs[1] <== regionKey;
    regionHasher.inputs[2] <== regionValue;
    
    component regionHashInLeaves = HashInLeaves(11);
    regionHashInLeaves.computedHash <== regionHasher.out;
    regionHashInLeaves.leaves <== leaves;
    signal regionHashValid <== enableRegionCheck * regionHashInLeaves.found + (1 - enableRegionCheck);
    regionHashValid === 1;

    // === District check
    component districtHasher = Poseidon(3);
    districtHasher.inputs[0] <== districtSalt;
    districtHasher.inputs[1] <== districtKey;
    districtHasher.inputs[2] <== districtValue;
    
    component districtHashInLeaves = HashInLeaves(11);
    districtHashInLeaves.computedHash <== districtHasher.out;
    districtHashInLeaves.leaves <== leaves;
    signal districtHashValid <== enableDistrictCheck * districtHashInLeaves.found + (1 - enableDistrictCheck);
    districtHashValid === 1;

    // === HOLDER BINDING ===
    component holderCommitment = Poseidon(1);
    holderCommitment.inputs[0] <== holderSecret;

    component holderHasher = Poseidon(3);
    holderHasher.inputs[0] <== holderSalt;
    holderHasher.inputs[1] <== HOLDER_COMMITMENT_KEY;
    holderHasher.inputs[2] <== holderCommitment.out;

    component holderHashInLeaves = HashInLeaves(11);
    holderHashInLeaves.computedHash <== holderHasher.out;
    holderHashInLeaves.leaves <== leaves;
    holderHashInLeaves.found === 1;

    // === NULLIFIER ===
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== holderSecret;
    nullifierHasher.inputs[1] <== electionId;
    nullifier <== nullifierHasher.out;

    signal voterSquare <== voter * voter;
}

component main {public [
    pubKey,
    currentDate,
    minAge,
    enableAgeCheck,
    requiredCountry,
    enableCountryCheck,
    allowedRegions,
    enableRegionCheck,
    allowedDistricts,
    enableDistrictCheck,
    electionId,
    voter
]} = MainCheck();
