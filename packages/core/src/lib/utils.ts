import { ethers, keccak256, Signer, toBeHex } from "ethers";
import MerkleTree from "fixed-merkle-tree";
import jwtTools from "jsonwebtoken";
import { HexString } from "ethers/lib.commonjs/utils/data";

export function toPaddedHex(bn: bigint, length = 32): string {
    return ethers.zeroPadValue(toBeHex(bn), length);
}
export const ZERO_KECCAK = "0x937759b0c00d3bc82439e3acdb505be98d7bca79f508bb77a8bfafc2666260a6"

/** Keccak-256 tree hasher used by the datastream Merkle trees (left, right as 32-byte words). */
export var keccakTreeHasher:(left: any, right: any) => any = (left: any, right: any) => {
    return keccak256(toPaddedHex(left) + toPaddedHex(right).slice(2));
};





export async function createKeccakMerkelTree(depth: number, leaves: string[]): Promise<MerkleTree> {
    
    const tree = new MerkleTree(depth, [ZERO_KECCAK], {hashFunction: keccakTreeHasher, zeroElement: ZERO_KECCAK});
    tree.bulkInsert(leaves)
   
    return tree;
}


export function createKeccakMerkelTreeSync(depth: number, leaves: string[]): MerkleTree {
    
    const tree = new MerkleTree(depth, [ZERO_KECCAK], {hashFunction: keccakTreeHasher, zeroElement: ZERO_KECCAK});
    tree.bulkInsert(leaves)
   
    return tree;
}


export async function signDataInsertRequestJWT(data:  HexString[], global_tree_index: number, inserted_at: number ,secret: Signer): Promise<string> {



    var data_hash = keccak256(ethers.solidityPacked(
        
        ["bytes32[]", "uint256", "uint256"],
        [data.map(d => toPaddedHex(BigInt(d))), global_tree_index, inserted_at]
    ));
    

    return await secret.signMessage(data_hash);
}
