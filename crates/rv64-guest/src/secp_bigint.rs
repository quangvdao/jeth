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
struct BigintSecp;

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
        let ecrecover = |p: &dyn Crypto| p.secp256k1_ecrecover(signature, recid, msg).ok();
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
}
