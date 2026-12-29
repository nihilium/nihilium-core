//! The protocol end to end, and each way it must refuse.

use nihilium_seal::client::WRAP_LEN;
use nihilium_seal::hybrid_kem::{decrypt_with, encrypt_to};
use nihilium_seal::processor::{REPLY_LEN, WRAPPED_LEN};
use nihilium_seal::test_util::DeterministicRng;
use nihilium_seal::{
    bound_metadata_root_hash, bound_reveal_value, requester_public, Requester, OPENING_INPUTS,
    eip712, open_reply, recover_vault_seed, reply_keygen, seal_encrypt, vault, verify_package, Error, HybridSecret,
    Openings, PackageBody, ProcessorKeys, ReleasedKeys, SealCiphertext, SignedPackage, BODY_LEN,
};

const CHAIN: u64 = 11155111;

fn hex32(s: &str) -> [u8; 32] {
    let s = s.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn rng(tag: u8) -> DeterministicRng {
    DeterministicRng::new([tag; 32])
}

struct Processor {
    keys: ProcessorKeys,
    id: [u8; 20],
}

struct World {
    processors: Vec<Processor>,
    openings: Vec<Openings>,
    packages: Vec<SignedPackage>,
    bodies: Vec<PackageBody>,
}

/// `n` processors, each with its own conditions and reveal preimage, all packages verified.
fn world(n: u8) -> World {
    let mut r = rng(1);
    let processors: Vec<Processor> = (0..n)
        .map(|i| Processor { keys: ProcessorKeys::from_seeds(&[10 + i; 32], &[50 + i; 32]), id: [i + 1; 20] })
        .collect();
    let openings: Vec<Openings> = (0..n)
        .map(|i| Openings { rv_pre: [100 + i; 32], unseal_root: [150 + i; 32], metadata_root: [7; 32] })
        .collect();
    let packages: Vec<SignedPackage> = processors
        .iter()
        .zip(&openings)
        .map(|(p, o)| p.keys.create_package(CHAIN, p.id, o.commitments(), &mut r))
        .collect();
    let bodies = processors
        .iter()
        .zip(&packages)
        .map(|(p, s)| verify_package(&p.keys.verifying_key(), &s.body.to_bytes(), &s.signature).unwrap())
        .collect();
    World { processors, openings, packages, bodies }
}

/// One processor's full unseal round trip, as the client sees it.
fn release(w: &World, i: usize, r: &mut DeterministicRng) -> ReleasedKeys {
    let reply_secret = reply_keygen(r);
    let request_hash = [0xee; 32];
    let opened = w.processors[i]
        .keys
        .open_request(&w.packages[i].body.to_bytes(), &w.packages[i].wrapped, &w.openings[i])
        .unwrap();
    assert_eq!(opened.unseal_root, w.openings[i].unseal_root);
    assert_eq!(opened.reveal_value, w.openings[i].reveal_value(&w.bodies[i].nonce));
    let released = opened.release(&Requester::key(reply_secret.public()), &request_hash, r).unwrap();
    assert_eq!(released.reply.len(), REPLY_LEN);
    let keys = open_reply(&reply_secret, &w.bodies[i], &request_hash, &released.reply).unwrap();
    assert_eq!(keys.keys_hash(), released.keys_hash, "the receipt hash is over what the client receives");
    assert!(keys.check(&w.bodies[i]).ok());
    keys
}

fn seal(w: &World, subsets: &[Vec<u16>], seed: &[u8; 32]) -> SealCiphertext {
    seal_encrypt(&w.bodies, subsets, seed, &mut rng(2)).unwrap()
}

#[test]
fn sizes_match_the_specification() {
    let w = world(1);
    assert_eq!(w.packages[0].body.to_bytes().len(), BODY_LEN);
    assert_eq!(BODY_LEN, 1915);
    assert_eq!(WRAPPED_LEN, 146);
    assert_eq!(w.packages[0].signature.len(), 4759);
    assert_eq!(w.processors[0].keys.verifying_key().to_bytes().len(), 2725);
    assert_eq!(REPLY_LEN, 1847);
    assert_eq!(WRAP_LEN, 48);
}

#[test]
fn threshold_seal_round_trip() {
    let w = world(4);
    let seed = [0x5e; 32];
    // every 2-subset of 4
    let subsets: Vec<Vec<u16>> = (0..4u16).flat_map(|a| (a + 1..4).map(move |b| vec![a, b])).collect();
    let s = seal(&w, &subsets, &seed);
    assert_eq!(s.wraps.len(), 6);
    let mut r = rng(3);
    for pair in &subsets {
        let released: Vec<(u16, ReleasedKeys)> = pair.iter().map(|&i| (i, release(&w, i as usize, &mut r))).collect();
        assert_eq!(*recover_vault_seed(&s, &w.bodies, &released).unwrap(), seed);
    }
    // more keys than needed also works
    let all: Vec<(u16, ReleasedKeys)> = (0..4u16).map(|i| (i, release(&w, i as usize, &mut r))).collect();
    assert_eq!(*recover_vault_seed(&s, &w.bodies, &all).unwrap(), seed);
}

#[test]
fn one_key_short_of_every_subset_recovers_nothing() {
    let w = world(5);
    let seed = [0x5e; 32];
    // a structured access structure: a fast pair, or a fallback triple
    let s = seal(&w, &[vec![0, 1], vec![2, 3, 4]], &seed);
    let mut r = rng(3);
    let k: Vec<ReleasedKeys> = (0..5).map(|i| release(&w, i, &mut r)).collect();
    let pick = |ix: &[u16]| ix.iter().map(|&i| (i, k[i as usize].clone())).collect::<Vec<_>>();
    assert_eq!(*recover_vault_seed(&s, &w.bodies, &pick(&[0, 1])).unwrap(), seed);
    assert_eq!(*recover_vault_seed(&s, &w.bodies, &pick(&[2, 3, 4])).unwrap(), seed);
    for short in [&[0u16][..], &[1], &[0, 2], &[0, 2, 3], &[1, 3, 4], &[2, 3], &[]] {
        assert_eq!(recover_vault_seed(&s, &w.bodies, &pick(short)).unwrap_err(), Error::NoSubset, "{short:?}");
    }
}

#[test]
fn a_subset_key_does_not_open_another_subsets_wrap() {
    let w = world(3);
    let mut s = seal(&w, &[vec![0, 1], vec![1, 2]], &[1; 32]);
    s.wraps.swap(0, 1);
    let mut r = rng(3);
    let released = vec![(0u16, release(&w, 0, &mut r)), (1u16, release(&w, 1, &mut r))];
    assert_eq!(recover_vault_seed(&s, &w.bodies, &released).unwrap_err(), Error::Decrypt);
}

#[test]
fn recovery_rejects_a_changed_seal() {
    let w = world(2);
    let seed = [9; 32];
    let good = seal(&w, &[vec![0, 1]], &seed);
    let mut r = rng(3);
    let released = vec![(0u16, release(&w, 0, &mut r)), (1u16, release(&w, 1, &mut r))];
    assert_eq!(*recover_vault_seed(&good, &w.bodies, &released).unwrap(), seed);

    let mut s = good.clone();
    s.wraps[0][0] ^= 1;
    assert_eq!(recover_vault_seed(&s, &w.bodies, &released).unwrap_err(), Error::Decrypt);
    let mut s = good.clone();
    s.kem_ciphertexts[1][5] ^= 1;
    assert_eq!(recover_vault_seed(&s, &w.bodies, &released).unwrap_err(), Error::Decrypt);
    // a different ephemeral key (here: another seal's) changes every derived key
    let mut s = good.clone();
    s.ephemeral = seal_encrypt(&w.bodies, &[vec![0, 1]], &seed, &mut rng(77)).unwrap().ephemeral;
    assert_eq!(recover_vault_seed(&s, &w.bodies, &released).unwrap_err(), Error::Decrypt);
    // packages in a different order are a different seal
    let swapped = vec![w.bodies[1].clone(), w.bodies[0].clone()];
    let swapped_keys = vec![(0u16, released[1].1.clone()), (1u16, released[0].1.clone())];
    assert_eq!(recover_vault_seed(&good, &swapped, &swapped_keys).unwrap_err(), Error::Decrypt);
}

#[test]
fn wrong_released_keys_are_named() {
    let w = world(2);
    let s = seal(&w, &[vec![0, 1]], &[9; 32]);
    let mut r = rng(3);
    let k0 = release(&w, 0, &mut r);
    let k1 = release(&w, 1, &mut r);
    // processor 1 answers with processor 0's keys
    assert!(!k0.check(&w.bodies[1]).p521 && !k0.check(&w.bodies[1]).mlkem);
    let err = recover_vault_seed(&s, &w.bodies, &[(0, k0.clone()), (1, k0.clone())]).unwrap_err();
    assert_eq!(err, Error::KeyMismatch(1));
    // only the lattice half is wrong
    let mut mixed = *k1.as_bytes();
    mixed[66] ^= 1;
    let mixed = ReleasedKeys::from_bytes(&mixed).unwrap();
    assert!(mixed.check(&w.bodies[1]).p521 && !mixed.check(&w.bodies[1]).mlkem);
    // only the curve half is wrong
    let mut mixed = *k1.as_bytes();
    mixed[65] ^= 1;
    let mixed = ReleasedKeys::from_bytes(&mixed).unwrap();
    assert!(!mixed.check(&w.bodies[1]).p521 && mixed.check(&w.bodies[1]).mlkem);
    // z does not affect the encapsulation key, so a changed z still passes the key check
    let mut z_changed = *k1.as_bytes();
    z_changed[129] ^= 1;
    assert!(ReleasedKeys::from_bytes(&z_changed).unwrap().check(&w.bodies[1]).ok());
}

#[test]
fn a_processor_opens_only_its_own_packages() {
    let w = world(2);
    let body = w.packages[0].body.to_bytes();
    let wrapped = w.packages[0].wrapped;
    let p0 = &w.processors[0].keys;
    assert!(p0.open_request(&body, &wrapped, &w.openings[0]).is_ok());

    // another processor's storage key
    let err = w.processors[1].keys.open_request(&body, &wrapped, &w.openings[0]).err().unwrap();
    assert_eq!(err, Error::WrappedKeys);
    // wrapped keys of another package
    let err = p0.open_request(&body, &w.packages[1].wrapped, &w.openings[0]).err().unwrap();
    assert_eq!(err, Error::WrappedKeysHash);
    // a body whose commitments were replaced (with the hash of the wrapped keys kept consistent)
    let mut forged = w.packages[0].body.clone();
    forged.commitments = w.openings[1].commitments();
    let err = p0.open_request(&forged.to_bytes(), &wrapped, &w.openings[1]).err().unwrap();
    assert_eq!(err, Error::WrappedKeys, "the body is associated data of the wrapped keys");
    // a body moved to another chain or another processor id
    let mut forged = w.packages[0].body.clone();
    forged.chain_id = 1;
    assert_eq!(p0.open_request(&forged.to_bytes(), &wrapped, &w.openings[0]).err().unwrap(), Error::WrappedKeys);
    let mut forged = w.packages[0].body.clone();
    forged.processor_id = [9; 20];
    assert_eq!(p0.open_request(&forged.to_bytes(), &wrapped, &w.openings[0]).err().unwrap(), Error::WrappedKeys);
}

#[test]
fn openings_must_match_the_commitments() {
    let w = world(1);
    let body = w.packages[0].body.to_bytes();
    let p = &w.processors[0].keys;
    for change in 0..3 {
        let mut o = w.openings[0].clone();
        match change {
            0 => o.rv_pre[0] ^= 1,
            1 => o.unseal_root[31] ^= 1,
            _ => o.metadata_root[7] ^= 1,
        }
        assert_eq!(p.open_request(&body, &w.packages[0].wrapped, &o).err().unwrap(), Error::Openings);
    }
}

#[test]
fn package_signature_needs_both_halves() {
    let w = world(2);
    let vk = w.processors[0].keys.verifying_key();
    let body = w.packages[0].body.to_bytes();
    let sig = w.packages[0].signature;
    assert!(verify_package(&vk, &body, &sig).is_ok());

    let mut s = sig;
    s[10] ^= 1; // the ECDSA half
    assert_eq!(verify_package(&vk, &body, &s).unwrap_err(), Error::Signature);
    let mut s = sig;
    s[132 + 100] ^= 1; // the ML-DSA half
    assert_eq!(verify_package(&vk, &body, &s).unwrap_err(), Error::Signature);
    // another processor's key
    assert_eq!(verify_package(&w.processors[1].keys.verifying_key(), &body, &sig).unwrap_err(), Error::Signature);
    // a changed body
    let mut b = w.packages[0].body.clone();
    b.nonce[0] ^= 1;
    assert_eq!(verify_package(&vk, &b.to_bytes(), &sig).unwrap_err(), Error::Signature);
    assert!(matches!(verify_package(&vk, &body, &sig[..4758]).unwrap_err(), Error::Length { .. }));
}

#[test]
fn body_encoding_round_trips_and_validates() {
    let w = world(1);
    let body = &w.packages[0].body;
    let bytes = body.to_bytes();
    assert_eq!(&PackageBody::from_bytes(&bytes).unwrap(), body);
    // fixed offsets a contract relies on
    assert_eq!(&bytes[..2], &[0, 1]);
    assert_eq!(&bytes[26..34], &CHAIN.to_be_bytes());
    assert_eq!(&bytes[34..54], &[1u8; 20]);
    assert_eq!(bytes[54], 0x04);
    assert_eq!(&bytes[1883..], &body.nonce);

    let mut b = bytes;
    b[1] = 2;
    assert_eq!(PackageBody::from_bytes(&b).unwrap_err(), Error::Version(2));
    let mut b = bytes;
    b[60] ^= 1; // no longer on the curve
    assert_eq!(PackageBody::from_bytes(&b).unwrap_err(), Error::Point);
    let mut b = bytes;
    b[54] = 0x02; // compressed-point prefix
    assert_eq!(PackageBody::from_bytes(&b).unwrap_err(), Error::Point);
    let mut b = bytes;
    b[187] = 0xff; // first coefficient 0xfff >= q
    b[188] |= 0x0f;
    assert_eq!(PackageBody::from_bytes(&b).unwrap_err(), Error::EncapsulationKey);
    let mut b = bytes;
    b[10] = 1; // chain id above 64 bits
    assert!(PackageBody::from_bytes(&b).is_err());
    assert!(matches!(PackageBody::from_bytes(&bytes[..1914]).unwrap_err(), Error::Length { .. }));
}

#[test]
fn access_structures_are_validated() {
    let w = world(3);
    let bad: [&[Vec<u16>]; 5] = [&[], &[vec![]], &[vec![1, 0]], &[vec![0, 0]], &[vec![0, 3]]];
    for subsets in bad {
        let err = seal_encrypt(&w.bodies, subsets, &[0; 32], &mut rng(2)).unwrap_err();
        assert!(matches!(err, Error::AccessStructure(_)), "{subsets:?}");
    }
    assert!(matches!(seal_encrypt(&[], &[vec![0]], &[0; 32], &mut rng(2)).unwrap_err(), Error::AccessStructure(_)));
}

#[test]
fn reply_is_bound_to_package_and_request() {
    let w = world(2);
    let mut r = rng(4);
    let reply_secret = reply_keygen(&mut r);
    let request_hash = [0xee; 32];
    let opened = w.processors[0]
        .keys
        .open_request(&w.packages[0].body.to_bytes(), &w.packages[0].wrapped, &w.openings[0])
        .unwrap();
    let released = opened.release(&Requester::key(reply_secret.public()), &request_hash, &mut r).unwrap();
    assert!(open_reply(&reply_secret, &w.bodies[0], &request_hash, &released.reply).is_ok());
    assert_eq!(open_reply(&reply_secret, &w.bodies[0], &[0xef; 32], &released.reply).err().unwrap(), Error::Decrypt);
    assert_eq!(open_reply(&reply_secret, &w.bodies[1], &request_hash, &released.reply).err().unwrap(), Error::Decrypt);
    let other = reply_keygen(&mut r);
    assert_eq!(open_reply(&other, &w.bodies[0], &request_hash, &released.reply).err().unwrap(), Error::Decrypt);
    let mut tampered = released.reply.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(open_reply(&reply_secret, &w.bodies[0], &request_hash, &tampered).err().unwrap(), Error::Decrypt);
}

#[test]
fn the_opening_inputs_carry_the_requester() {
    let w = world(1);
    let mut r = rng(4);
    let open = || {
        w.processors[0].keys.open_request(&w.packages[0].body.to_bytes(), &w.packages[0].wrapped, &w.openings[0]).unwrap()
    };
    let alice = Requester::key(reply_keygen(&mut r).public());
    let mallory = Requester::key(reply_keygen(&mut r).public());
    let (a, m, p) = (open().opening_inputs(&alice), open().opening_inputs(&mallory), open().opening_inputs(&Requester::Public));

    // the first seven are the package's, whoever asks
    assert_eq!(a[..7], m[..7]);
    assert_eq!(a[..7], p[..7]);
    assert_eq!(a[0], w.openings[0].reveal_value(&w.bodies[0].nonce));
    // the last three differ per requester, and each is below 2^248
    for i in 7..OPENING_INPUTS {
        assert_ne!(a[i], m[i], "input {i}");
        assert_ne!(a[i], p[i], "input {i}");
        assert_eq!(a[i][0], 0, "input {i}");
    }
    assert_eq!(a[7], alice.key_hash());
    assert_eq!(p[7], requester_public());
    assert_eq!(a[8], bound_reveal_value(&a[0], &a[7]));
    assert_eq!(a[9], bound_metadata_root_hash(&a[2], &a[7]));
    assert_ne!(a[8], a[9]);
}

#[test]
fn an_empty_reply_key_asks_for_a_release_in_the_clear() {
    let w = world(1);
    let mut r = rng(4);
    assert!(Requester::from_reply_key(&[]).unwrap() == Requester::Public);
    let key = reply_keygen(&mut r).public();
    assert!(Requester::from_reply_key(&key.to_bytes()).unwrap() == Requester::key(key));
    assert!(Requester::from_reply_key(&[4u8; 10]).is_err());

    let opened =
        w.processors[0].keys.open_request(&w.packages[0].body.to_bytes(), &w.packages[0].wrapped, &w.openings[0]).unwrap();
    let released = opened.release(&Requester::Public, &[0xee; 32], &mut r).unwrap();
    assert!(released.clear);
    let keys = ReleasedKeys::from_bytes(&released.reply).unwrap();
    assert!(keys.check(&w.bodies[0]).ok());
    assert_eq!(keys.keys_hash(), released.keys_hash);
}

#[test]
fn hybrid_encryption_separates_labels_and_context() {
    let mut r = rng(5);
    let secret = HybridSecret::generate(&mut r);
    let blob = encrypt_to(&secret.public(), b"label-a", b"ctx", b"hello", &mut r).unwrap();
    assert_eq!(decrypt_with(&secret, b"label-a", b"ctx", &blob).unwrap().as_slice(), b"hello");
    assert_eq!(decrypt_with(&secret, b"label-b", b"ctx", &blob).unwrap_err(), Error::Decrypt);
    assert_eq!(decrypt_with(&secret, b"label-a", b"ctz", &blob).unwrap_err(), Error::Decrypt);
    for at in [0usize, 133, 133 + 1568] {
        let mut b = blob.clone();
        b[at + 3] ^= 1;
        assert_eq!(decrypt_with(&secret, b"label-a", b"ctx", &b).unwrap_err(), Error::Decrypt, "byte {at}");
    }
    assert_eq!(decrypt_with(&secret, b"label-a", b"ctx", &blob[..100]).unwrap_err(), Error::Decrypt);
    // private key bytes round trip
    let again = HybridSecret::from_bytes(secret.to_bytes().as_ref()).unwrap();
    assert!(again.public() == secret.public());
}

#[test]
fn vault_payload_and_deposits() {
    let seed = [0x42; 32];
    let mut r = rng(6);
    let payload = vault::payload_encrypt(&seed, b"the sealed payload", &mut r);
    assert_eq!(vault::payload_decrypt(&seed, &payload).unwrap().as_slice(), b"the sealed payload");
    assert_eq!(vault::payload_decrypt(&[0x43; 32], &payload).unwrap_err(), Error::Decrypt);
    assert_ne!(payload, vault::payload_encrypt(&seed, b"the sealed payload", &mut r), "fresh nonce each time");

    let deposit_key = vault::deposit_public_key(&seed);
    assert!(deposit_key == vault::deposit_public_key(&seed), "derived, not random");
    assert!(deposit_key != vault::deposit_public_key(&[0x43; 32]));
    let d1 = vault::deposit_encrypt(&deposit_key, b"first deposit", &mut r).unwrap();
    let d2 = vault::deposit_encrypt(&deposit_key, b"second deposit", &mut r).unwrap();
    assert_eq!(vault::deposit_decrypt(&seed, &d1).unwrap().as_slice(), b"first deposit");
    assert_eq!(vault::deposit_decrypt(&seed, &d2).unwrap().as_slice(), b"second deposit");
    assert_eq!(vault::deposit_decrypt(&[0x43; 32], &d1).unwrap_err(), Error::Decrypt);
    // a deposit is not readable as a payload
    assert!(vault::payload_decrypt(&seed, &d1).is_err());
}

/// Values computed independently with ethers (TypedDataEncoder and keccak256).
#[test]
fn hashes_match_ethers() {
    assert_eq!(
        eip712::domain_separator(CHAIN),
        hex32("0xe20871b045479ae9044430e9f4a5f83bb7e4bbff4ede44af9d541a49a8e3ca7f")
    );
    assert_eq!(
        eip712::package_digest(CHAIN, &[0x11; 32]),
        hex32("0xdc864cacdeb912e917373543ea795dbac689c9a2b1e637a3307ee4f2e18a32ac")
    );
    assert_eq!(
        eip712::receipt_digest(CHAIN, &[0x11; 32], &[0x22; 32], &[0x33; 32]),
        hex32("0x9016e18fc79d855238fc40187a2665f65579b8c51e9a594914abeb86b063509c")
    );
    let o = Openings { rv_pre: [0xa1; 32], unseal_root: [0xb2; 32], metadata_root: [0xc3; 32] };
    let c = o.commitments();
    assert_eq!(c.c_rv, hex32("0xea38596da32b06fb951600c3c1a0bed0d882b65e623f05a30953073567849329"));
    assert_eq!(c.c_root, hex32("0x1cb39b471e14b29879a41d0934930919ddd3c9a242e3847744d011a8468d8e0d"));
    assert_eq!(c.c_meta, hex32("0x18c6646b04eeaca12d742b30300bc9a2bf89f935b4dd6462af0950d2ed555bf7"));
    // both are the Keccak hash shifted right by one byte, so they are below 2^248
    assert_eq!(
        o.reveal_value(&[0xd4; 32]),
        hex32("0x0024dc70736c15b8b9fcb5aff3b71e801d4af36fa19383ddfb2837e800124a65")
    );
    assert_eq!(o.metadata_root_hash(), hex32("0x000794ef1bdb3b556cd8efecd7282caaf1bf10f4a97f07b53d6b804dcb370560"));
}

#[test]
fn signing_keys_are_deterministic_and_separated() {
    let a = ProcessorKeys::from_seeds(&[1; 32], &[2; 32]);
    let b = ProcessorKeys::from_seeds(&[1; 32], &[3; 32]);
    let c = ProcessorKeys::from_seeds(&[4; 32], &[2; 32]);
    assert!(a.verifying_key() == b.verifying_key(), "the storage key does not affect the signing key");
    assert!(a.verifying_key() != c.verifying_key());
    assert_ne!(a.verifying_key().key_id(), c.verifying_key().key_id());
    // one-time keys differ between packages of the same processor
    let o = Openings { rv_pre: [1; 32], unseal_root: [2; 32], metadata_root: [3; 32] };
    let mut r = rng(8);
    let p1 = a.create_package(CHAIN, [1; 20], o.commitments(), &mut r);
    let p2 = a.create_package(CHAIN, [1; 20], o.commitments(), &mut r);
    assert!(p1.body.keys != p2.body.keys);
    assert_ne!(p1.body.nonce, p2.body.nonce);
    assert_ne!(p1.wrapped, p2.wrapped);
}

#[test]
fn seal_ciphertext_storage_encoding() {
    let w = world(5);
    let s = seal(&w, &[vec![0, 1], vec![2, 3, 4], vec![0, 4]], &[3; 32]);
    let bytes = s.to_bytes();
    assert_eq!(bytes.len(), 32 + 133 + 2 + 5 * 1568 + 4 + (2 + 4 + 48) + (2 + 6 + 48) + (2 + 4 + 48));
    assert_eq!(SealCiphertext::from_bytes(&bytes).unwrap(), s);
    assert!(SealCiphertext::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(SealCiphertext::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_err());
    // an index beyond the number of processors is rejected at parse time
    let mut b = bytes.clone();
    let first_subset = 32 + 133 + 2 + 5 * 1568 + 4;
    b[first_subset + 5] = 9;
    assert!(matches!(SealCiphertext::from_bytes(&b).unwrap_err(), Error::AccessStructure(_)));
}
