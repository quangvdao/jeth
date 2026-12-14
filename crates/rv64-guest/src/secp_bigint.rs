#[cfg(target_arch = "riscv64")]
use alloc::sync::Arc;
#[cfg(target_arch = "riscv64")]
use alloy_consensus::crypto::install_default_provider;
use alloy_consensus::crypto::{CryptoProvider, RecoveryError};
use alloy_primitives::{keccak256, Address, B256};
#[cfg(target_arch = "riscv64")]
use revm_precompile::install_crypto;
use revm_precompile::{Crypto, PrecompileHalt};
use secp256k1_xbigint::{recover_sec1, verify_sec1, Native};

// Recovery and verification call the Xbigint MULMOD and INVMOD words for the
// secp256k1 field and group order. The library rejects every input that the
// software provider rejects, and it never inverts zero.
#[derive(Debug)]
pub(crate) struct BigintSecp;

#[cfg(target_arch = "riscv64")]
pub(crate) fn install() {
    install_default_provider(Arc::new(BigintSecp)).expect("install Alloy crypto provider");
    assert!(install_crypto(BigintSecp), "install REVM crypto provider");
}

impl CryptoProvider for BigintSecp {
    fn recover_signer_unchecked(
        &self,
        signature: &[u8; 65],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        let (recid, compact) = signature.split_last().ok_or_else(RecoveryError::new)?;
        let compact: &[u8; 64] = compact.try_into().map_err(|_| RecoveryError::new())?;
        let key = recover_sec1(&mut Native::default(), compact, msg, *recid)
            .ok_or_else(RecoveryError::new)?;
        Ok(Address::from_word(hash_key(&key)))
    }

    fn verify_and_compute_signer_unchecked(
        &self,
        key: &[u8; 65],
        signature: &[u8; 64],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        // High s verifies as its normalized form does, so no normalization is needed.
        if !verify_sec1(&mut Native::default(), key, signature, msg) {
            return Err(RecoveryError::new());
        }
        Ok(Address::from_word(hash_key(key)))
    }
}

impl Crypto for BigintSecp {
    fn secp256r1_verify_signature(&self, msg: &[u8; 32], sig: &[u8; 64], pk: &[u8; 64]) -> bool {
        p256_bigint::verify_signature(msg, sig, pk)
    }

    fn secp256k1_ecrecover(
        &self,
        signature: &[u8; 64],
        recid: u8,
        msg: &[u8; 32],
    ) -> Result<[u8; 32], PrecompileHalt> {
        let key = recover_sec1(&mut Native::default(), signature, msg, recid)
            .ok_or(PrecompileHalt::Secp256k1RecoverFailed)?;
        let mut hash = hash_key(&key);
        hash[..12].fill(0);
        Ok(hash.0)
    }

    fn bn254_g1_add(&self, p1: &[u8], p2: &[u8]) -> Result<[u8; 64], PrecompileHalt> {
        bn254_g1::add(p1, p2)
    }

    fn bn254_g1_mul(&self, point: &[u8], scalar: &[u8]) -> Result<[u8; 64], PrecompileHalt> {
        bn254_g1::mul(point, scalar)
    }

    fn verify_kzg_proof(
        &self,
        z: &[u8; 32],
        y: &[u8; 32],
        commitment: &[u8; 48],
        proof: &[u8; 48],
    ) -> Result<(), PrecompileHalt> {
        crate::kzg::verify(z, y, commitment, proof)
    }
}

fn hash_key(key: &[u8; 65]) -> B256 {
    keccak256(&key[1..])
}

// The vendored EIP-7702 hook expects the same padded address as ECRECOVER.
#[cfg(target_arch = "riscv64")]
#[no_mangle]
unsafe extern "C" fn jeth_ecrecover_prehash(
    sig: *const [u8; 64],
    recid: u8,
    msg: *const [u8; 32],
    out: *mut [u8; 32],
) -> u8 {
    // SAFETY: the only caller constructs separate, live arrays of these lengths.
    match BigintSecp.secp256k1_ecrecover(unsafe { &*sig }, recid, unsafe { &*msg }) {
        Ok(address) => {
            // SAFETY: the caller supplies a writable 32-byte output array.
            unsafe { out.write(address) };
            1
        }
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp_software::SoftwareSecp;
    use alloy_primitives::b256;
    use k256::{
        ecdsa::SigningKey,
        elliptic_curve::{sec1::ToEncodedPoint, PrimeField},
        AffinePoint,
    };

    fn compact(r: [u8; 32], s: [u8; 32]) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&r);
        bytes[32..].copy_from_slice(&s);
        bytes
    }

    fn scalar(value: u8) -> [u8; 32] {
        let mut result = [0; 32];
        result[31] = value;
        result
    }

    // Both providers must give the same result on every entry point, including failures.
    fn assert_same(signature: &[u8; 64], recid: u8, msg: &[u8; 32], key: &[u8; 65]) {
        let ecrecover = |p: &dyn Crypto| p.secp256k1_ecrecover(signature, recid, msg);
        assert_eq!(ecrecover(&BigintSecp), ecrecover(&SoftwareSecp));
        let mut alloy = [0; 65];
        alloy[..64].copy_from_slice(signature);
        alloy[64] = recid;
        let recover = |p: &dyn CryptoProvider| p.recover_signer_unchecked(&alloy, msg).ok();
        assert_eq!(recover(&BigintSecp), recover(&SoftwareSecp));
        let verify = |p: &dyn CryptoProvider| {
            p.verify_and_compute_signer_unchecked(key, signature, msg)
                .ok()
        };
        assert_eq!(verify(&BigintSecp), verify(&SoftwareSecp));
    }

    #[test]
    fn bigint_secp_matches_software_secp() {
        let mut cases = Vec::new();
        for (secret, msg) in [(31, [0xff; 32]), (1, [0; 32]), (2, scalar(1))] {
            let signer = SigningKey::from_slice(&scalar(secret)).unwrap();
            let public = signer.verifying_key().to_encoded_point(false);
            let public: [u8; 65] = public.as_bytes().try_into().unwrap();
            let (signature, id) = signer.sign_prehash_recoverable(&msg).unwrap();
            let (r, s) = signature.split_scalars();
            let low: [u8; 64] = signature.to_bytes().into();
            let high = compact(r.to_repr().into(), (-*s).to_bytes().into());
            for parity in 0..4 {
                cases.push((low, parity, msg, public));
                cases.push((high, parity, msg, public));
            }
            let mut hybrid = public;
            hybrid[0] = 6 + (public[64] & 1);
            cases.push((low, id.to_byte(), msg, hybrid));
            cases.push((low, id.to_byte(), [24; 32], public));
        }
        let msg = scalar(1);
        let generator = AffinePoint::GENERATOR.to_encoded_point(false);
        let generator: [u8; 65] = generator.as_bytes().try_into().unwrap();
        let gx: [u8; 32] = generator[1..33].try_into().unwrap();
        for (signature, recid) in [
            (compact(scalar(2), scalar(1)), 2), // x = n + 2, both parities
            (compact(scalar(2), scalar(1)), 3),
            (compact(gx, scalar(1)), 0), // R = G, s = z = 1: infinity
            (compact(scalar(0), scalar(1)), 0),
            (compact(scalar(2), scalar(0)), 0),
            (compact([0xff; 32], scalar(1)), 0),
            (compact(scalar(1), scalar(1)), 2), // x = n + 1 does not decompress
            (compact([0x80; 32], scalar(1)), 2), // r + n overflows
        ] {
            cases.push((signature, recid, msg, generator));
        }
        // Key G with r = 2, s = 1 and z = n - 2: u1·G + u2·G is the point at infinity.
        let z = b256!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f").0;
        cases.push((compact(scalar(2), scalar(1)), 0, z, generator));
        for (signature, recid, msg, key) in &cases {
            assert_same(signature, *recid, msg, key);
        }
    }

    #[test]
    fn bigint_secp_matches_software_secp_on_random_signatures() {
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        let mut word = || {
            // splitmix64.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut bytes = || -> [u8; 32] {
            core::array::from_fn::<_, 4, _>(|_| word().to_be_bytes())
                .concat()
                .try_into()
                .unwrap()
        };
        for _ in 0..64 {
            let Ok(signer) = SigningKey::from_slice(&bytes()) else {
                continue;
            };
            let public = signer.verifying_key().to_encoded_point(false);
            let public: [u8; 65] = public.as_bytes().try_into().unwrap();
            let msg = bytes();
            let (signature, id) = signer.sign_prehash_recoverable(&msg).unwrap();
            let low: [u8; 64] = signature.to_bytes().into();
            assert_same(&low, id.to_byte(), &msg, &public);
            assert_same(&low, id.to_byte() ^ 1, &msg, &public);
            assert_same(&low, id.to_byte(), &bytes(), &public);
        }
    }
}

#[cfg(test)]
mod p256_dispatch_tests {
    use super::BigintSecp;
    use alloy_primitives::hex;
    use revm_precompile::secp256r1::{p256_verify, p256_verify_osaka};

    #[test]
    fn actual_revm_dispatch_matches_software() {
        const CHILD: &str = "JETH_P256_DISPATCH_CHILD";
        // REVM freezes its provider on first use. The child installs BigintSecp
        // before any dispatch; the parent retains the stock provider.
        let mut inputs: Vec<Vec<u8>> = include_str!("p256_bigint/revm-vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
            .map(|row| hex::decode(row.split_ascii_whitespace().nth(2).unwrap()).unwrap())
            .collect();
        inputs.extend((0..=192).map(|length| vec![0; length]));
        let child = std::env::var_os(CHILD).is_some();
        if child {
            assert!(revm_precompile::install_crypto(BigintSecp));
        }
        let results: Vec<_> = inputs
            .iter()
            .flat_map(|input| {
                [0, 3449, 3450, 6899, 6900, u64::MAX]
                    .map(|gas| (p256_verify(input, gas), p256_verify_osaka(input, gas)))
            })
            .collect();
        let receipt = format!("P256_DISPATCH_RESULTS: {results:?}");
        if child {
            println!("{receipt}");
        } else {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "secp_bigint::p256_dispatch_tests::actual_revm_dispatch_matches_software",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let actual = stdout
                .lines()
                .find(|line| line.starts_with("P256_DISPATCH_RESULTS: "))
                .unwrap();
            assert_eq!(receipt, actual);
        }
    }
}

#[cfg(test)]
#[path = "bn254_bigint_field_test.rs"]
mod bn254_bigint_field_test;
#[path = "bn254_g1.rs"]
mod bn254_g1;
#[cfg(test)]
#[path = "bn254_tests.rs"]
mod bn254_tests;
#[path = "p256_bigint.rs"]
mod p256_bigint;
