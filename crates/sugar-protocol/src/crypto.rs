//! Shared P-256 curve/scalar encoding, HMAC-SHA256, and constant-time comparison helpers.

use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

/// Constant-time slice equality check.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC 2104 HMAC-SHA256 (pure Rust, zero external crypto dependencies beyond `sha2`).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// Convert arbitrary big-endian unsigned bytes to a P-256 `Scalar` mod n.
pub fn scalar_from_be_bytes_mod_n(be: &[u8]) -> Scalar {
    if be.len() <= 32 {
        let mut padded = [0u8; 32];
        padded[32 - be.len()..].copy_from_slice(be);
        <Scalar as Reduce<U256>>::reduce_bytes(&padded.into())
    } else {
        let mut acc = Scalar::ZERO;
        let base = Scalar::from(256u64);
        for &b in be {
            acc = acc * base + Scalar::from(b as u64);
        }
        acc
    }
}

pub fn scalar_to_be32(s: &Scalar) -> [u8; 32] {
    let bytes = s.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

pub fn point_to_uncompressed(pt: &ProjectivePoint) -> [u8; 65] {
    let ep = pt.to_affine().to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(ep.as_bytes());
    out
}

pub fn point_to_xy_bytes(pt: &ProjectivePoint) -> [u8; 64] {
    let ep = pt.to_affine().to_encoded_point(false);
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(ep.x().expect("non-identity point x"));
    out[32..64].copy_from_slice(ep.y().expect("non-identity point y"));
    out
}

pub fn point_from_xy_bytes(x_bytes: &[u8], y_bytes: &[u8]) -> Option<ProjectivePoint> {
    let x_arr: [u8; 32] = x_bytes.try_into().ok()?;
    let y_arr: [u8; 32] = y_bytes.try_into().ok()?;
    let xb: FieldBytes = x_arr.into();
    let yb: FieldBytes = y_arr.into();
    let ep = EncodedPoint::from_affine_coordinates(&xb, &yb, false);
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    affine.map(ProjectivePoint::from)
}

pub fn point_from_sec1_bytes(bytes: &[u8]) -> Option<ProjectivePoint> {
    let ep = EncodedPoint::from_bytes(bytes).ok()?;
    let opt = ProjectivePoint::from_encoded_point(&ep);
    if bool::from(opt.is_some()) {
        Some(opt.unwrap())
    } else {
        None
    }
}
