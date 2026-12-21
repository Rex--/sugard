//! Pure-Rust Tandem v2 (6-digit pairing code) EC-JPAKE, HKDF-SHA256, and HMAC-SHA256.
//!
//! Matches `io.particle.crypto.EcJpake`, `JpakeAuthBuilder`, `Hkdf`, and `HmacSha256`
//! from `jwoglom/pumpX2` (mbedTLS / Thread EC-JPAKE on P-256 with SHA-256).

use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::Field;
use p256::{EncodedPoint, ProjectivePoint, Scalar, U256};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const CLIENT_ID: &[u8] = b"client";
pub const SERVER_ID: &[u8] = b"server";
pub const CURVE_TYPE_NAMED: u8 = 3;
pub const CURVE_ID_SECP256R1: u16 = 23; // RFC 4492 §5.1.1

pub const OPCODE_JPAKE_1A_REQ: u8 = 32;
pub const OPCODE_JPAKE_1A_RES: u8 = 33;
pub const OPCODE_JPAKE_1B_REQ: u8 = 34;
pub const OPCODE_JPAKE_1B_RES: u8 = 35;
pub const OPCODE_JPAKE_2_REQ: u8 = 36;
pub const OPCODE_JPAKE_2_RES: u8 = 37;
pub const OPCODE_JPAKE_3_REQ: u8 = 38;
pub const OPCODE_JPAKE_3_RES: u8 = 39;
pub const OPCODE_JPAKE_4_REQ: u8 = 40;
pub const OPCODE_JPAKE_4_RES: u8 = 41;

#[derive(Debug, Error)]
pub enum TandemAuthError {
    #[error("invalid EC-JPAKE state: {0}")]
    InvalidState(&'static str),
    #[error("invalid EC-JPAKE packet: {0}")]
    InvalidPacket(String),
    #[error("EC-JPAKE ZKP verification failed")]
    ZkpFailed,
    #[error("key confirmation HMAC mismatch (wrong 6-digit pairing code or expired secret)")]
    KeyConfirmationFailed,
}

/// Pure-Rust HMAC-SHA256 (zero external crate dependency beyond `sha2`).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Tandem HKDF-SHA256 matching `Hkdf.build(nonce, derivedSecret)`.
///
/// 1. `prk = HMAC-SHA256(key = nonce, data = key_material)`
/// 2. `okm = HMAC-SHA256(key = prk, data = [0x01])`
pub fn tandem_hkdf(nonce: &[u8], key_material: &[u8]) -> [u8; 32] {
    let salt: &[u8] = if nonce.is_empty() { &[0u8; 32] } else { nonce };
    let prk = hmac_sha256(salt, key_material);
    hmac_sha256(&prk, &[0x01])
}

/// Constant-time 32-byte comparison.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Convert arbitrary big-endian unsigned bytes (<= 32 bytes) to a P-256 `Scalar` mod n.
fn bytes_to_scalar(be: &[u8]) -> Scalar {
    if be.len() <= 32 {
        let mut padded = [0u8; 32];
        padded[32 - be.len()..].copy_from_slice(be);
        <Scalar as Reduce<U256>>::reduce_bytes(&padded.into())
    } else {
        // Reduce byte-by-byte via Horner's rule mod n
        let mut acc = Scalar::ZERO;
        let base = Scalar::from(256u64);
        for &b in be {
            acc = acc * base + Scalar::from(b as u64);
        }
        acc
    }
}

fn scalar_to_be32(s: &Scalar) -> [u8; 32] {
    let bytes = s.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn point_to_uncompressed(p: &ProjectivePoint) -> [u8; 65] {
    let ep = p.to_affine().to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(ep.as_bytes());
    out
}

fn point_from_bytes(bytes: &[u8]) -> Result<ProjectivePoint, TandemAuthError> {
    let ep = EncodedPoint::from_bytes(bytes)
        .map_err(|_| TandemAuthError::InvalidPacket("invalid SEC1 point".into()))?;
    let opt = ProjectivePoint::from_encoded_point(&ep);
    if bool::from(opt.is_some()) {
        Ok(opt.unwrap())
    } else {
        Err(TandemAuthError::InvalidPacket(
            "point not on P-256 curve".into(),
        ))
    }
}

/// Generate a random scalar in `[1, n-1]` using the supplied RNG (matches BouncyCastle's
/// `BigIntegers.createRandomInRange(1, n-1, rand)` when fed a deterministic test stream).
fn random_scalar<R: RngCore>(rng: &mut R) -> Scalar {
    let mut buf = [0u8; 32];
    let n = U256::from_be_hex(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    );
    loop {
        rng.fill_bytes(&mut buf);
        let u = U256::from_be_slice(&buf);
        if u > U256::ZERO && u < n {
            let s = <Scalar as Reduce<U256>>::reduce_bytes(&buf.into());
            if !bool::from(s.is_zero()) {
                return s;
            }
        }
    }
}

/// ZKP Schnorr hash matching `EcJpake.zkpHash` (length-prefixed uncompressed points + id).
fn zkp_hash(
    g: &ProjectivePoint,
    v: &ProjectivePoint,
    x: &ProjectivePoint,
    id: &[u8],
) -> Scalar {
    let mut hasher = Sha256::new();
    for pt in [g, v, x] {
        let enc = point_to_uncompressed(pt);
        hasher.update((enc.len() as u32).to_be_bytes());
        hasher.update(enc);
    }
    hasher.update((id.len() as u32).to_be_bytes());
    hasher.update(id);
    let digest = hasher.finalize();
    <Scalar as Reduce<U256>>::reduce_bytes(&digest)
}

fn write_point(out: &mut Vec<u8>, p: &ProjectivePoint) {
    let enc = point_to_uncompressed(p);
    out.push(enc.len() as u8); // 65 = 0x41
    out.extend_from_slice(&enc);
}

fn write_scalar(out: &mut Vec<u8>, s: &Scalar) {
    // Always write full 32 bytes (zero-padded) — matches pumpX2's fixed EcJpake.writeNum!
    let enc = scalar_to_be32(s);
    out.push(32);
    out.extend_from_slice(&enc);
}

fn write_zkp<R: RngCore>(
    out: &mut Vec<u8>,
    g: &ProjectivePoint,
    x: &Scalar,
    x_pub: &ProjectivePoint,
    id: &[u8],
    rng: &mut R,
) {
    let v = random_scalar(rng);
    let v_pub = *g * v;
    let h = zkp_hash(g, &v_pub, x_pub, id);
    let r = v - (*x * h);
    write_point(out, &v_pub);
    write_scalar(out, &r);
}

fn read_point(data: &[u8], pos: &mut usize) -> Result<ProjectivePoint, TandemAuthError> {
    if *pos >= data.len() {
        return Err(TandemAuthError::InvalidPacket(
            "unexpected EOF reading point length".into(),
        ));
    }
    let len = data[*pos] as usize;
    *pos += 1;
    if *pos + len > data.len() {
        return Err(TandemAuthError::InvalidPacket(format!(
            "truncated point: need {len}, have {}",
            data.len() - *pos
        )));
    }
    let pt = point_from_bytes(&data[*pos..*pos + len])?;
    *pos += len;
    Ok(pt)
}

fn read_scalar(data: &[u8], pos: &mut usize) -> Result<Scalar, TandemAuthError> {
    if *pos >= data.len() {
        return Err(TandemAuthError::InvalidPacket(
            "unexpected EOF reading scalar length".into(),
        ));
    }
    let len = data[*pos] as usize;
    *pos += 1;
    if len == 0 || *pos + len > data.len() {
        return Err(TandemAuthError::InvalidPacket(format!(
            "invalid scalar length {len}"
        )));
    }
    let s = bytes_to_scalar(&data[*pos..*pos + len]);
    *pos += len;
    Ok(s)
}

fn read_zkp(
    data: &[u8],
    pos: &mut usize,
    g: &ProjectivePoint,
    x_pub: &ProjectivePoint,
    id: &[u8],
) -> Result<(), TandemAuthError> {
    let v_pub = read_point(data, pos)?;
    let r = read_scalar(data, pos)?;
    let h = zkp_hash(g, &v_pub, x_pub, id);
    let check = (*g * r) + (*x_pub * h);
    if check != v_pub {
        return Err(TandemAuthError::ZkpFailed);
    }
    Ok(())
}

/// Core mbedTLS/Thread P-256 EC-JPAKE client (role = `client`, peer = `server`).
pub struct TandemEcJpake {
    s: Scalar,
    xm1: Option<Scalar>,
    xm1_pub: Option<ProjectivePoint>,
    xm2: Option<Scalar>,
    xm2_pub: Option<ProjectivePoint>,
    xp1: Option<ProjectivePoint>,
    xp2: Option<ProjectivePoint>,
    xp: Option<ProjectivePoint>,
}

impl TandemEcJpake {
    pub fn new(pairing_code: &str) -> Self {
        Self::from_secret_bytes(pairing_code.as_bytes())
    }

    pub fn from_secret_bytes(secret: &[u8]) -> Self {
        let s = bytes_to_scalar(secret);
        Self {
            s,
            xm1: None,
            xm1_pub: None,
            xm2: None,
            xm2_pub: None,
            xp1: None,
            xp2: None,
            xp: None,
        }
    }

    /// Generate the 330-byte client Round 1 payload (`[0..165]` for 1a, `[165..330]` for 1b).
    pub fn generate_round1<R: RngCore>(&mut self, rng: &mut R) -> Vec<u8> {
        let g = ProjectivePoint::GENERATOR;
        let xm1 = random_scalar(rng);
        let xm1_pub = g * xm1;
        let mut out = Vec::with_capacity(330);
        write_point(&mut out, &xm1_pub);
        write_zkp(&mut out, &g, &xm1, &xm1_pub, CLIENT_ID, rng);

        let xm2 = random_scalar(rng);
        let xm2_pub = g * xm2;
        write_point(&mut out, &xm2_pub);
        write_zkp(&mut out, &g, &xm2, &xm2_pub, CLIENT_ID, rng);

        self.xm1 = Some(xm1);
        self.xm1_pub = Some(xm1_pub);
        self.xm2 = Some(xm2);
        self.xm2_pub = Some(xm2_pub);
        out
    }

    /// Parse & verify the server's Round 1 payload (330 bytes, 1a || 1b).
    pub fn read_round1(&mut self, data: &[u8]) -> Result<(), TandemAuthError> {
        let g = ProjectivePoint::GENERATOR;
        let mut pos = 0;
        let xp1 = read_point(data, &mut pos)?;
        read_zkp(data, &mut pos, &g, &xp1, SERVER_ID)?;
        let xp2 = read_point(data, &mut pos)?;
        read_zkp(data, &mut pos, &g, &xp2, SERVER_ID)?;
        self.xp1 = Some(xp1);
        self.xp2 = Some(xp2);
        Ok(())
    }

    /// Generate the 165-byte client Round 2 payload (no curve header for CLIENT role).
    pub fn generate_round2<R: RngCore>(&mut self, rng: &mut R) -> Result<Vec<u8>, TandemAuthError> {
        let xm1_pub = self
            .xm1_pub
            .ok_or(TandemAuthError::InvalidState("round1 not generated"))?;
        let xm2 = self
            .xm2
            .ok_or(TandemAuthError::InvalidState("round1 not generated"))?;
        let xp1 = self
            .xp1
            .ok_or(TandemAuthError::InvalidState("peer round1 not read"))?;
        let xp2 = self
            .xp2
            .ok_or(TandemAuthError::InvalidState("peer round1 not read"))?;

        // Consume 16 blinding bytes like mbedTLS/EcJpake.mulSecret (adds multiple of n, same mod n)
        let mut blind = [0u8; 16];
        rng.fill_bytes(&mut blind);

        let g2 = xp1 + xp2 + xm1_pub;
        let xm = xm2 * self.s;
        let xm_pub = g2 * xm;

        let mut out = Vec::with_capacity(165);
        write_point(&mut out, &xm_pub);
        write_zkp(&mut out, &g2, &xm, &xm_pub, CLIENT_ID, rng);
        Ok(out)
    }

    /// Parse & verify the server's Round 2 payload (168 bytes: 3-byte curve header + point + ZKP).
    pub fn read_round2(&mut self, data: &[u8]) -> Result<(), TandemAuthError> {
        let xm1_pub = self
            .xm1_pub
            .ok_or(TandemAuthError::InvalidState("round1 not generated"))?;
        let xm2_pub = self
            .xm2_pub
            .ok_or(TandemAuthError::InvalidState("round1 not generated"))?;
        let xp1 = self
            .xp1
            .ok_or(TandemAuthError::InvalidState("peer round1 not read"))?;

        if data.len() < 3 {
            return Err(TandemAuthError::InvalidPacket(
                "round2 too short for curve id".into(),
            ));
        }
        if data[0] != CURVE_TYPE_NAMED {
            return Err(TandemAuthError::InvalidPacket(format!(
                "unexpected curve type {}",
                data[0]
            )));
        }
        let curve_id = u16::from_be_bytes([data[1], data[2]]);
        if curve_id != CURVE_ID_SECP256R1 {
            return Err(TandemAuthError::InvalidPacket(format!(
                "unexpected curve id {curve_id}"
            )));
        }
        let mut pos = 3;
        let g2 = xm1_pub + xm2_pub + xp1;
        let xp = read_point(data, &mut pos)?;
        read_zkp(data, &mut pos, &g2, &xp, SERVER_ID)?;
        self.xp = Some(xp);
        Ok(())
    }

    /// Derive the 32-byte shared secret `SHA-256(K.x)` (full 32-byte big-endian X coordinate).
    pub fn derive_secret<R: RngCore>(&self, rng: &mut R) -> Result<[u8; 32], TandemAuthError> {
        let xm2 = self
            .xm2
            .ok_or(TandemAuthError::InvalidState("round1 not generated"))?;
        let xp2 = self
            .xp2
            .ok_or(TandemAuthError::InvalidState("peer round1 not read"))?;
        let xp = self
            .xp
            .ok_or(TandemAuthError::InvalidState("peer round2 not read"))?;

        // Consume 16 blinding bytes like EcJpake.mulSecret
        let mut blind = [0u8; 16];
        rng.fill_bytes(&mut blind);

        let neg_xm2_s = -(xm2 * self.s);
        let k = (xp + (xp2 * neg_xm2_s)) * xm2;
        let enc = point_to_uncompressed(&k);
        // enc[0] == 0x04, enc[1..33] == full 32-byte big-endian X coordinate
        Ok(Sha256::digest(&enc[1..33]).into())
    }
}

/// High-level Tandem v2 JPAKE authentication state machine (`Jpake1a`..`Jpake4` or cached `Jpake3`..`Jpake4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JpakeStep {
    BootstrapInitial,
    Round1aSent,
    Round1aReceived,
    Round1bSent,
    Round1bReceived,
    Round2Sent,
    Round2Received,
    ConfirmInitial,
    Confirm3Sent,
    Confirm3Received,
    Confirm4Sent,
    Confirm4Received,
    Complete,
    Invalid,
}

pub struct TandemJpakeAuth {
    jpake: TandemEcJpake,
    pub step: JpakeStep,
    client_round1: Vec<u8>,
    server_round1a: Vec<u8>,
    pub derived_secret: Option<[u8; 32]>,
    pub server_nonce3: Option<[u8; 8]>,
    pub client_nonce4: Option<[u8; 8]>,
    server_nonce4: Option<[u8; 8]>,
    server_digest4: Option<[u8; 32]>,
}

impl TandemJpakeAuth {
    /// Create a new auth session. Pass `Some(derived_secret)` to skip Rounds 1–2 on reconnect.
    pub fn new(pairing_code: &str, derived_secret: Option<[u8; 32]>) -> Self {
        let step = if derived_secret.is_some() {
            JpakeStep::ConfirmInitial
        } else {
            JpakeStep::BootstrapInitial
        };
        Self {
            jpake: TandemEcJpake::new(pairing_code),
            step,
            client_round1: Vec::new(),
            server_round1a: Vec::new(),
            derived_secret,
            server_nonce3: None,
            client_nonce4: None,
            server_nonce4: None,
            server_digest4: None,
        }
    }

    pub fn is_done(&self) -> bool {
        self.step == JpakeStep::Complete
    }

    pub fn is_invalid(&self) -> bool {
        self.step == JpakeStep::Invalid
    }

    /// Produce the next `(opcode, cargo)` request to send on `AUTHORIZATION`, or `None` when done.
    pub fn next_request(&mut self) -> Result<Option<(u8, Vec<u8>)>, TandemAuthError> {
        let mut rng = OsRng;
        self.next_request_with_rng(&mut rng)
    }

    pub fn next_request_with_rng<R: RngCore>(
        &mut self,
        rng: &mut R,
    ) -> Result<Option<(u8, Vec<u8>)>, TandemAuthError> {
        match self.step {
            JpakeStep::BootstrapInitial => {
                self.client_round1 = self.jpake.generate_round1(rng);
                let mut cargo = vec![0u8; 167];
                let slice = &self.client_round1[..165.min(self.client_round1.len())];
                cargo[2..2 + slice.len()].copy_from_slice(slice);
                self.step = JpakeStep::Round1aSent;
                Ok(Some((OPCODE_JPAKE_1A_REQ, cargo)))
            }
            JpakeStep::Round1aReceived => {
                let mut cargo = vec![0u8; 167];
                let slice = &self.client_round1[165..330.min(self.client_round1.len())];
                cargo[2..2 + slice.len()].copy_from_slice(slice);
                self.step = JpakeStep::Round1bSent;
                Ok(Some((OPCODE_JPAKE_1B_REQ, cargo)))
            }
            JpakeStep::Round1bReceived => {
                let r2 = self.jpake.generate_round2(rng)?;
                let mut cargo = vec![0u8; 167];
                let slice = &r2[..165.min(r2.len())];
                cargo[2..2 + slice.len()].copy_from_slice(slice);
                self.step = JpakeStep::Round2Sent;
                Ok(Some((OPCODE_JPAKE_2_REQ, cargo)))
            }
            JpakeStep::Round2Received => {
                let secret = self.jpake.derive_secret(rng)?;
                self.derived_secret = Some(secret);
                self.step = JpakeStep::Confirm3Sent;
                Ok(Some((OPCODE_JPAKE_3_REQ, vec![0, 0])))
            }
            JpakeStep::ConfirmInitial => {
                self.step = JpakeStep::Confirm3Sent;
                Ok(Some((OPCODE_JPAKE_3_REQ, vec![0, 0])))
            }
            JpakeStep::Confirm3Received => {
                let secret = self
                    .derived_secret
                    .ok_or(TandemAuthError::InvalidState("missing derived_secret"))?;
                let server_nonce3 = self
                    .server_nonce3
                    .ok_or(TandemAuthError::InvalidState("missing server_nonce3"))?;
                let mut client_nonce4 = [0u8; 8];
                rng.fill_bytes(&mut client_nonce4);
                let session_key = tandem_hkdf(&server_nonce3, &secret);
                let digest = hmac_sha256(&session_key, &client_nonce4);
                self.client_nonce4 = Some(client_nonce4);

                let mut cargo = vec![0u8; 50];
                cargo[2..10].copy_from_slice(&client_nonce4);
                // cargo[10..18] = reserved zeros
                cargo[18..50].copy_from_slice(&digest);
                self.step = JpakeStep::Confirm4Sent;
                Ok(Some((OPCODE_JPAKE_4_REQ, cargo)))
            }
            JpakeStep::Confirm4Received => {
                let secret = self
                    .derived_secret
                    .ok_or(TandemAuthError::InvalidState("missing derived_secret"))?;
                let server_nonce3 = self
                    .server_nonce3
                    .ok_or(TandemAuthError::InvalidState("missing server_nonce3"))?;
                let server_nonce4 = self
                    .server_nonce4
                    .ok_or(TandemAuthError::InvalidState("missing server_nonce4"))?;
                let server_digest4 = self
                    .server_digest4
                    .ok_or(TandemAuthError::InvalidState("missing server_digest4"))?;

                let session_key = tandem_hkdf(&server_nonce3, &secret);
                let expected = hmac_sha256(&session_key, &server_nonce4);
                if ct_eq(&server_digest4, &expected) {
                    self.step = JpakeStep::Complete;
                    Ok(None)
                } else {
                    self.step = JpakeStep::Invalid;
                    Err(TandemAuthError::KeyConfirmationFailed)
                }
            }
            _ => Ok(None),
        }
    }

    /// Process a response `(opcode, cargo)` received on `AUTHORIZATION`.
    pub fn process_response(&mut self, opcode: u8, cargo: &[u8]) -> Result<(), TandemAuthError> {
        match (self.step, opcode) {
            (JpakeStep::Round1aSent, OPCODE_JPAKE_1A_RES) => {
                if cargo.len() < 10 || cargo.len() > 167 {
                    return Err(TandemAuthError::InvalidPacket(format!(
                        "Jpake1aResponse bad len {}",
                        cargo.len()
                    )));
                }
                // Note: do NOT zero-pad between 1a and 1b — preserve exact unpadded bytes from 1a!
                // Actually each half has 1 point (66B) + 1 ZKP (66B + 1B + <=32B) = <=165B.
                // read_round1 reads length-prefixed point+ZKP for Xp1, then immediately Xp2.
                // If 1a had a 31-byte ZKP scalar, cargo[2..] has length 164 (no padding) or 165 (zero-padded).
                // Strip any trailing zero padding only by parsing Xp1's exact length, or if pump sends unpadded cargo, cargo[2..] is exact!
                self.server_round1a = cargo[2..].to_vec();
                self.step = JpakeStep::Round1aReceived;
                Ok(())
            }
            (JpakeStep::Round1bSent, OPCODE_JPAKE_1B_RES) => {
                if cargo.len() < 10 || cargo.len() > 167 {
                    return Err(TandemAuthError::InvalidPacket(format!(
                        "Jpake1bResponse bad len {}",
                        cargo.len()
                    )));
                }
                // Trim any fixed-size zero padding after Xp1's ZKP in round1a before concatenating 1b
                let mut r1a_pos = 0usize;
                let _ = read_point(&self.server_round1a, &mut r1a_pos)?;
                let _ = read_point(&self.server_round1a, &mut r1a_pos)?;
                let _ = read_scalar(&self.server_round1a, &mut r1a_pos)?;
                let mut combined = Vec::with_capacity(r1a_pos + cargo.len() - 2);
                combined.extend_from_slice(&self.server_round1a[..r1a_pos]);
                combined.extend_from_slice(&cargo[2..]);
                self.jpake.read_round1(&combined)?;
                self.step = JpakeStep::Round1bReceived;
                Ok(())
            }
            (JpakeStep::Round2Sent, OPCODE_JPAKE_2_RES) => {
                if cargo.len() < 10 || cargo.len() > 170 {
                    return Err(TandemAuthError::InvalidPacket(format!(
                        "Jpake2Response bad len {}",
                        cargo.len()
                    )));
                }
                self.jpake.read_round2(&cargo[2..])?;
                self.step = JpakeStep::Round2Received;
                Ok(())
            }
            (JpakeStep::Confirm3Sent, OPCODE_JPAKE_3_RES) => {
                if cargo.len() != 18 {
                    return Err(TandemAuthError::InvalidPacket(format!(
                        "Jpake3SessionKeyResponse bad len {}",
                        cargo.len()
                    )));
                }
                let mut nonce = [0u8; 8];
                nonce.copy_from_slice(&cargo[2..10]);
                self.server_nonce3 = Some(nonce);
                self.step = JpakeStep::Confirm3Received;
                Ok(())
            }
            (JpakeStep::Confirm4Sent, OPCODE_JPAKE_4_RES) => {
                if cargo.len() != 50 {
                    return Err(TandemAuthError::InvalidPacket(format!(
                        "Jpake4KeyConfirmationResponse bad len {}",
                        cargo.len()
                    )));
                }
                let mut nonce = [0u8; 8];
                nonce.copy_from_slice(&cargo[2..10]);
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&cargo[18..50]);
                self.server_nonce4 = Some(nonce);
                self.server_digest4 = Some(digest);
                self.step = JpakeStep::Confirm4Received;
                Ok(())
            }
            _ => Err(TandemAuthError::InvalidPacket(format!(
                "unexpected opcode {opcode} in state {:?}",
                self.step
            ))),
        }
    }
}
