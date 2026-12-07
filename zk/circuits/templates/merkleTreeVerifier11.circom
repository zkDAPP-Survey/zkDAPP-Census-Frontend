pragma circom 2.1.6;

include "../../../node_modules/circomlib/circuits/poseidon.circom";


template MerkleTreeVerifier11() {
    signal input leaves[11];
    signal input expectedRoot;

    component l1[6];
    for (var i = 0; i < 6; i++) {
        l1[i] = Poseidon(2);
        l1[i].inputs[0] <== leaves[2 * i];
        l1[i].inputs[1] <== leaves[i < 5 ? 2 * i + 1 : 2 * i];
    }
    component l2[3];
    for (var i = 0; i < 3; i++) {
        l2[i] = Poseidon(2);
        l2[i].inputs[0] <== l1[2 * i].out;
        l2[i].inputs[1] <== l1[2 * i + 1].out;
    }
    component l3a = Poseidon(2);
    l3a.inputs[0] <== l2[0].out;
    l3a.inputs[1] <== l2[1].out;
    component l3b = Poseidon(2);
    l3b.inputs[0] <== l2[2].out;
    l3b.inputs[1] <== l2[2].out;
    component root = Poseidon(2);
    root.inputs[0] <== l3a.out;
    root.inputs[1] <== l3b.out;

    expectedRoot === root.out;
}
