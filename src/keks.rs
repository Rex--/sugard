//! Pure-Rust Dexcom G7 KEKS (EC-JPAKE + Certificate Auth) protocol implementation.
//!
//! Matches NightscoutFoundation/xDrip `libkeks` wire framing and cryptography byte-for-byte.

use std::path::Path;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::Field;
use p256::pkcs8::DecodePrivateKey;
use p256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, error, info, warn};

pub const FIELD_SIZE: usize = 32;
pub const PACKET_SIZE: usize = FIELD_SIZE * 5; // 160 bytes

pub const ALICE_ID: &[u8] = b"client";
pub const BOB_ID: &[u8] = b"server";

pub const CMD_JPAKE: u8 = 0x0A;
pub const CMD_AUTH_REQ: u8 = 0x02;
pub const CMD_AUTH_CHAL: u8 = 0x04;
pub const CMD_AUTH_STATUS: u8 = 0x05;
pub const CMD_CERT_INFO: u8 = 0x0B;
pub const CMD_SIGN_CHAL: u8 = 0x0C;

pub const TIME_EXTENDED: &[u8] = b"\x06\x19";
pub const TIME_EXTENDED2: &[u8] = b"\xff\x06\x01";
pub const TIME_EXTENDED3: &[u8] = b"\x06\x00";
pub const CHALLENGE_OUT: &[u8] = b"\x0d\x00\x02";
pub const GET_DATA_G7: &[u8] = b"\x4e";
pub const GET_DATA_ONE: &[u8] = b"\x4e\x0a\xa9";

#[derive(Debug, Error)]
pub enum KeksError {
    #[error("EC point is not on secp256r1 curve")]
    InvalidCurvePoint,
    #[error("invalid length: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },
    #[error("authentication hash mismatch (check 4-digit pairing code)")]
    WrongPairingCode,
    #[error("sensor requires G7 client certificates (certs.json missing)")]
    MissingCertificates,
    #[error("sensor rejected certificate info in {state:?}: {hex}")]
    CertRejected { state: KeksState, hex: String },
    #[error("sensor rejected challenge in SEND_KEY_CHALLENGE: {hex}")]
    ChallengeRejected { hex: String },
    #[error("ECDSA key/signing error: {0}")]
    Ecdsa(String),
    #[error("failed to load certificates from {path}: {source}")]
    CertLoad {
        path: String,
        #[source]
        source: anyhow::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeksState {
    Init,
    RoundStart,
    Round1,
    Round2,
    Round3,
    RequestAuth,
    ChallengeReply,
    Pairing,
    SendCert0,
    SendCert1,
    SendCert1Out,
    SendCert2,
    SendCert2Out,
    SendKeyChallenge,
    SendKeyChallengeOut,
    GetData,
    GetData2,
    BondFailure,
    Unknown,
}

fn dont_clear_accumulator(state: KeksState) -> bool {
    matches!(
        state,
        KeksState::SendCert1
            | KeksState::SendCert1Out
            | KeksState::SendCert2
            | KeksState::SendCert2Out
    )
}

fn scalar_from_be_bytes_mod_q(bytes: &[u8]) -> Scalar {
    let mut padded = [0u8; 32];
    let len = bytes.len().min(32);
    padded[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    let uint = U256::from_be_slice(&padded);
    <Scalar as Reduce<U256>>::reduce(uint)
}

pub fn random_exponent() -> Scalar {
    loop {
        let s = Scalar::random(&mut OsRng);
        if !bool::from(s.is_zero()) {
            return s;
        }
    }
}

pub fn point_from_bytes(x_bytes: &[u8], y_bytes: &[u8]) -> Result<ProjectivePoint, KeksError> {
    if x_bytes.len() != FIELD_SIZE || y_bytes.len() != FIELD_SIZE {
        return Err(KeksError::InvalidLength {
            expected: FIELD_SIZE,
            got: x_bytes.len(),
        });
    }
    let x_arr: [u8; 32] = x_bytes.try_into().map_err(|_| KeksError::InvalidLength {
        expected: FIELD_SIZE,
        got: x_bytes.len(),
    })?;
    let y_arr: [u8; 32] = y_bytes.try_into().map_err(|_| KeksError::InvalidLength {
        expected: FIELD_SIZE,
        got: y_bytes.len(),
    })?;
    let xb: FieldBytes = x_arr.into();
    let yb: FieldBytes = y_arr.into();
    let ep = EncodedPoint::from_affine_coordinates(&xb, &yb, false);
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    match affine {
        Some(a) => Ok(ProjectivePoint::from(a)),
        None => Err(KeksError::InvalidCurvePoint),
    }
}

pub fn point_to_bytes(pt: &ProjectivePoint) -> [u8; 64] {
    let ep = pt.to_affine().to_encoded_point(false);
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(ep.x().expect("non-identity point x"));
    out[32..64].copy_from_slice(ep.y().expect("non-identity point y"));
    out
}

pub fn point_to_uncompressed(pt: &ProjectivePoint) -> [u8; 65] {
    let ep = pt.to_affine().to_encoded_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(ep.as_bytes());
    out
}

#[derive(Debug, Clone)]
pub struct EcKeyPair {
    pub priv_key: Scalar,
    pub pub_key: ProjectivePoint,
}

impl EcKeyPair {
    pub fn generate() -> Self {
        let priv_key = random_exponent();
        let pub_key = ProjectivePoint::GENERATOR * priv_key;
        Self { priv_key, pub_key }
    }
}

#[derive(Debug, Clone)]
pub struct JpakePacket {
    pub proof: Scalar,
    pub point1: ProjectivePoint,
    pub point2: ProjectivePoint,
}

impl JpakePacket {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < PACKET_SIZE {
            return None;
        }
        let point1 = point_from_bytes(&data[0..32], &data[32..64]).ok()?;
        let point2 = point_from_bytes(&data[64..96], &data[96..128]).ok()?;
        let proof = scalar_from_be_bytes_mod_q(&data[128..160]);
        Some(Self {
            proof,
            point1,
            point2,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PACKET_SIZE);
        out.extend_from_slice(&point_to_bytes(&self.point1));
        out.extend_from_slice(&point_to_bytes(&self.point2));
        out.extend_from_slice(&self.proof.to_bytes());
        debug_assert_eq!(out.len(), PACKET_SIZE);
        out
    }
}

pub fn zkp_hash(
    g: &ProjectivePoint,
    gv: &ProjectivePoint,
    gx: &ProjectivePoint,
    party: &[u8],
) -> Scalar {
    let mut h = Sha256::new();
    let g_b = point_to_uncompressed(g);
    let gv_b = point_to_uncompressed(gv);
    let gx_b = point_to_uncompressed(gx);
    for blob in [&g_b[..], &gv_b[..], &gx_b[..], party] {
        h.update((blob.len() as u32).to_be_bytes());
        h.update(blob);
    }
    let digest = h.finalize();
    scalar_from_be_bytes_mod_q(&digest)
}

pub fn make_zkp_packet(g: &ProjectivePoint, kp: &EcKeyPair, party: &[u8]) -> JpakePacket {
    let v = random_exponent();
    let gv = *g * v;
    let h = zkp_hash(g, &gv, &kp.pub_key, party);
    let proof = v - (h * kp.priv_key);
    JpakePacket {
        proof,
        point1: kp.pub_key,
        point2: gv,
    }
}

pub fn validate_zkp(
    g: &ProjectivePoint,
    pub_pt: &ProjectivePoint,
    gv: &ProjectivePoint,
    proof: &Scalar,
    party: &[u8],
) -> bool {
    let h = zkp_hash(g, gv, pub_pt, party);
    let lhs = (*g * *proof) + (*pub_pt * h);
    lhs == *gv
}

pub fn aes_challenge_hash(key16: &[u8], challenge8: &[u8]) -> Result<[u8; 8], KeksError> {
    if key16.len() != 16 {
        return Err(KeksError::InvalidLength {
            expected: 16,
            got: key16.len(),
        });
    }
    if challenge8.len() != 8 {
        return Err(KeksError::InvalidLength {
            expected: 8,
            got: challenge8.len(),
        });
    }
    let cipher = Aes128::new_from_slice(key16).map_err(|_| KeksError::InvalidLength {
        expected: 16,
        got: key16.len(),
    })?;
    let mut block_bytes = [0u8; 16];
    block_bytes[0..8].copy_from_slice(challenge8);
    block_bytes[8..16].copy_from_slice(challenge8);
    let mut block = Block::from(block_bytes);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 8];
    out.copy_from_slice(&block[0..8]);
    Ok(out)
}

pub fn sign_ecdsa_challenge(
    priv_pkcs8_der: &[u8],
    challenge_packet: &[u8],
) -> Result<[u8; 64], KeksError> {
    if challenge_packet.len() < 18 {
        return Err(KeksError::InvalidLength {
            expected: 18,
            got: challenge_packet.len(),
        });
    }
    let pchallenge = &challenge_packet[2..18];
    let signing_key = SigningKey::from_pkcs8_der(priv_pkcs8_der)
        .map_err(|e| KeksError::Ecdsa(e.to_string()))?;
    let sig: Signature = signing_key.sign(pchallenge);
    let raw = sig.to_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct KeksCertBundle {
    pub part_a: Vec<u8>, // keks_p1 (Intermediate CA X.509 DER)
    pub part_b: Vec<u8>, // keks_p2 (Client Leaf X.509 DER)
    pub part_c: Vec<u8>, // keks_p3 (PKCS#8 ECDSA P-256 private key DER)
}

#[derive(Deserialize)]
struct CertsJson {
    keks_p1: String,
    keks_p2: String,
    keks_p3: String,
}

impl KeksCertBundle {
    pub fn from_json_file(path: impl AsRef<Path>) -> Result<Self, KeksError> {
        let p = path.as_ref();
        let text = std::fs::read_to_string(p).map_err(|e| KeksError::CertLoad {
            path: p.display().to_string(),
            source: e.into(),
        })?;
        let parsed: CertsJson = serde_json::from_str(&text).map_err(|e| KeksError::CertLoad {
            path: p.display().to_string(),
            source: e.into(),
        })?;
        let part_a = hex::decode(parsed.keks_p1.trim()).map_err(|e| KeksError::CertLoad {
            path: p.display().to_string(),
            source: e.into(),
        })?;
        let part_b = hex::decode(parsed.keks_p2.trim()).map_err(|e| KeksError::CertLoad {
            path: p.display().to_string(),
            source: e.into(),
        })?;
        let part_c = hex::decode(parsed.keks_p3.trim()).map_err(|e| KeksError::CertLoad {
            path: p.display().to_string(),
            source: e.into(),
        })?;
        Ok(Self {
            part_a,
            part_b,
            part_c,
        })
    }
}

/// Port of `jamorham.keks.Plugin` state machine for Dexcom G7.
pub struct KeksSession {
    pub password: String,
    pub password_bytes: Vec<u8>,
    password_scalar: Scalar,

    pub certs: Option<KeksCertBundle>,
    pub saved_key: Option<[u8; 16]>,
    pub already_bonded: bool,
    pub alice_id: Vec<u8>,
    pub bob_id: Vec<u8>,

    pub key_a: EcKeyPair,
    pub key_b: EcKeyPair,
    pub remote_packets: [Option<JpakePacket>; 3],

    pub state: KeksState,
    accumulator: Vec<u8>,
    expected_size: usize,
    pub sequence: u32,
    pub last_token: Option<[u8; 8]>,
    pub remote_challenge: Option<[u8; 8]>,
    pub presponse: Option<[u8; 64]>,
    pub ready_for_data: bool,
    pub bond_failed: bool,
}

impl KeksSession {
    pub fn new(
        password: &str,
        certs: Option<KeksCertBundle>,
        saved_key: Option<[u8; 16]>,
        already_bonded: bool,
    ) -> Self {
        Self::with_ids(password, certs, saved_key, already_bonded, ALICE_ID, BOB_ID)
    }

    pub fn with_ids(
        password: &str,
        certs: Option<KeksCertBundle>,
        saved_key: Option<[u8; 16]>,
        already_bonded: bool,
        alice_id: &[u8],
        bob_id: &[u8],
    ) -> Self {
        let trimmed = password.trim().to_string();
        let mut pw = trimmed.as_bytes().to_vec();
        if trimmed.len() == 6 {
            let mut prefixed = Vec::with_capacity(8);
            prefixed.extend_from_slice(b"00");
            prefixed.extend_from_slice(&pw);
            pw = prefixed;
        }
        let password_scalar = scalar_from_be_bytes_mod_q(&pw);
        Self {
            password: trimmed,
            password_bytes: pw,
            password_scalar,
            certs,
            saved_key,
            already_bonded,
            alice_id: alice_id.to_vec(),
            bob_id: bob_id.to_vec(),
            key_a: EcKeyPair::generate(),
            key_b: EcKeyPair::generate(),
            remote_packets: [None, None, None],
            state: KeksState::Init,
            accumulator: Vec::new(),
            expected_size: 0,
            sequence: 0,
            last_token: None,
            remote_challenge: None,
            presponse: None,
            ready_for_data: false,
            bond_failed: false,
        }
    }

    fn change_state(&mut self, new_state: KeksState) {
        debug!("KEKS state: {:?} -> {:?}", self.state, new_state);
        if !dont_clear_accumulator(new_state) {
            self.accumulator.clear();
        }
        self.state = new_state;
    }

    pub fn on_connected(&mut self) {
        self.sequence = 0;
        if self.saved_key.is_none() && self.remote_packets[2].is_none() {
            self.reset_keys();
        }
        self.change_state(KeksState::RoundStart);
    }

    pub fn reset_keys(&mut self) {
        self.saved_key = None;
        self.remote_packets = [None, None, None];
        self.key_a = EcKeyPair::generate();
        self.key_b = EcKeyPair::generate();
    }

    pub fn bond_now(packet: &[u8]) -> bool {
        packet == TIME_EXTENDED || packet == TIME_EXTENDED2 || packet == TIME_EXTENDED3
    }

    pub fn make_round1_packet(&self) -> JpakePacket {
        make_zkp_packet(&ProjectivePoint::GENERATOR, &self.key_a, &self.alice_id)
    }

    pub fn make_round2_packet(&self) -> JpakePacket {
        make_zkp_packet(&ProjectivePoint::GENERATOR, &self.key_b, &self.alice_id)
    }

    pub fn make_round3_packet(&self) -> JpakePacket {
        let p1 = self.remote_packets[0].as_ref().expect("remote round 1 packet");
        let p2 = self.remote_packets[1].as_ref().expect("remote round 2 packet");
        let x2s = self.key_b.priv_key * self.password_scalar;
        let x134 = self.key_a.pub_key + p1.point1 + p2.point1;
        let a_pt = x134 * x2s;
        make_zkp_packet(
            &x134,
            &EcKeyPair {
                priv_key: x2s,
                pub_key: a_pt,
            },
            &self.alice_id,
        )
    }

    pub fn compute_shared_key(&self) -> [u8; 32] {
        let p2 = self.remote_packets[1].as_ref().expect("remote round 2 packet");
        let p3 = self.remote_packets[2].as_ref().expect("remote round 3 packet");
        let x2 = self.key_b.priv_key;
        let x2s = x2 * self.password_scalar;
        let neg_x2s = -x2s;
        let k_pt = (p3.point1 + (p2.point1 * neg_x2s)) * x2;
        let ep = k_pt.to_affine().to_encoded_point(false);
        let x_bytes = ep.x().expect("shared key non-identity");
        let digest = Sha256::digest(x_bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn get_short_shared_key(&mut self) -> [u8; 16] {
        if let Some(k) = self.saved_key {
            return k;
        }
        let full = self.compute_shared_key();
        let mut short = [0u8; 16];
        short.copy_from_slice(&full[0..16]);
        self.saved_key = Some(short);
        short
    }

    fn make_auth_request_tx2(&mut self) -> Vec<u8> {
        let mut token = [0u8; 8];
        OsRng.fill_bytes(&mut token);
        self.last_token = Some(token);
        // Always target Smartphone slot (0x02) on Dexcom G7 (both initial pairing and bonded reconnects).
        let slot: u8 = 0x02;
        let mut out = Vec::with_capacity(10);
        out.push(CMD_AUTH_REQ);
        out.extend_from_slice(&token);
        out.push(slot);
        out
    }

    fn expected_bytes_for_state(&self) -> usize {
        match self.state {
            KeksState::Round1 | KeksState::Round2 | KeksState::Round3 => PACKET_SIZE,
            KeksState::SendCert1
            | KeksState::SendCert1Out
            | KeksState::SendCert2
            | KeksState::SendCert2Out => {
                if self.expected_size > 0 {
                    self.expected_size
                } else {
                    0x179005
                }
            }
            KeksState::SendKeyChallenge => 64,
            _ => 0x602910,
        }
    }

    fn position_from_state(&self) -> Option<usize> {
        match self.state {
            KeksState::Round1 => Some(0),
            KeksState::Round2 => Some(1),
            KeksState::Round3 => Some(2),
            _ => None,
        }
    }

    fn validate_current_packet(&self) -> bool {
        if matches!(
            self.state,
            KeksState::SendCert1Out | KeksState::SendCert2Out
        ) {
            return true;
        }
        let Some(pos) = self.position_from_state() else {
            return false;
        };
        let Some(pkt) = self.remote_packets[pos].as_ref() else {
            return false;
        };
        match self.state {
            KeksState::Round1 | KeksState::Round2 => validate_zkp(
                &ProjectivePoint::GENERATOR,
                &pkt.point1,
                &pkt.point2,
                &pkt.proof,
                &self.bob_id,
            ),
            KeksState::Round3 => {
                let p1 = self.remote_packets[0].as_ref().expect("round 1 packet");
                let g = self.key_a.pub_key + self.key_b.pub_key + p1.point1;
                validate_zkp(&g, &pkt.point1, &pkt.point2, &pkt.proof, &self.bob_id)
            }
            _ => false,
        }
    }

    /// Process notification chunk on ExtraData (`F8083538`). Returns `true` when ready to advance.
    pub fn received_extra_data(&mut self, data: &[u8]) -> bool {
        self.accumulator.extend_from_slice(data);
        let expected = self.expected_bytes_for_state();
        debug!(
            "ExtraData in {:?}: +{} bytes ({}/{})",
            self.state,
            data.len(),
            self.accumulator.len(),
            expected
        );
        if self.accumulator.len() < expected {
            return false;
        }

        let raw = std::mem::take(&mut self.accumulator);

        if matches!(
            self.state,
            KeksState::SendCert1Out | KeksState::SendCert2Out
        ) {
            debug!(
                "Received sensor cert chunk ({} bytes) in {:?}",
                raw.len(),
                self.state
            );
            return true;
        }

        if self.state == KeksState::SendKeyChallenge {
            debug!("Received sensor 64-byte signature on ExtraData in SendKeyChallenge");
            return false;
        }

        let Some(pos) = self.position_from_state() else {
            return false;
        };
        let pkt = JpakePacket::parse(&raw);
        self.remote_packets[pos] = pkt;
        if self.remote_packets[pos].is_none() || !self.validate_current_packet() {
            warn!("ZKP validation failed in {:?}", self.state);
            self.remote_packets[pos] = None;
            return false;
        }
        info!("Validated J-PAKE {:?} packet from sensor", self.state);
        true
    }

    /// Process indication on Authentication (`F8083535`). Returns `Ok(true)` when ready to advance.
    pub fn received_auth_response(&mut self, data: &[u8]) -> Result<bool, KeksError> {
        debug!("Auth RX in {:?}: {}", self.state, hex::encode(data));

        if self.state == KeksState::RequestAuth {
            if data.len() < 17 {
                warn!("Short AuthChallengeRx ({} bytes)", data.len());
                return Ok(false);
            }
            if self.saved_key.is_none() {
                let key = self.get_short_shared_key();
                let token = self.last_token.expect("last_token set in RequestAuth");
                let expected_hash = aes_challenge_hash(&key, &token)?;
                if &data[1..9] != expected_hash.as_slice() {
                    error!(
                        "Sensor challenge hash mismatch! expected={} got={} (wrong pairing code?)",
                        hex::encode(expected_hash),
                        hex::encode(&data[1..9])
                    );
                    self.reset_keys();
                    if self.sequence > 1 {
                        return Err(KeksError::WrongPairingCode);
                    }
                    return Ok(false);
                }
                info!("Verified sensor J-PAKE challenge hash");
            }
            let mut chal = [0u8; 8];
            chal.copy_from_slice(&data[9..17]);
            self.remote_challenge = Some(chal);
            return Ok(true);
        }

        if self.state == KeksState::ChallengeReply {
            if data.len() < 3 || data[0] != CMD_AUTH_STATUS {
                warn!("Unexpected packet in ChallengeReply: {}", hex::encode(data));
                return Ok(false);
            }
            let authenticated = data[1] == 1;
            let bonded_val = data[2];
            let bonded = bonded_val == 1;
            let needs_refresh = bonded_val == 3;
            info!("AuthStatus: authenticated={authenticated} bonded={bonded_val}");
            if needs_refresh {
                self.reset_keys();
            }
            if !authenticated {
                self.reset_keys();
                self.bond_failed = true;
                self.change_state(if !bonded {
                    KeksState::BondFailure
                } else {
                    KeksState::Unknown
                });
                return Ok(true);
            }
            if bonded {
                info!("Authenticated and already bonded!");
                self.change_state(if self.password_bytes.len() > 4 {
                    KeksState::GetData
                } else {
                    KeksState::GetData2
                });
                return Ok(true);
            }
            self.expected_size = 0;
            self.presponse = None;
            if self.password_bytes.len() > 4 {
                self.change_state(KeksState::Pairing);
            } else {
                if self.certs.is_none() {
                    return Err(KeksError::MissingCertificates);
                }
                self.change_state(KeksState::SendCert0);
            }
            return Ok(true);
        }

        if self.state == KeksState::Pairing {
            return Ok(true);
        }

        if matches!(self.state, KeksState::SendCert1 | KeksState::SendCert2) {
            if data.len() == 7 && data[0] == CMD_CERT_INFO {
                let st = data[1];
                let which = data[2];
                let size = u16::from_le_bytes([data[3], data[4]]) as usize;
                info!("CertInfoRx: state={st} which={which} sensor_cert_size={size}");
                if st == 0 && size > 0 {
                    self.expected_size = size;
                    self.change_state(self.state);
                    return Ok(true);
                }
            }
            return Err(KeksError::CertRejected {
                state: self.state,
                hex: hex::encode(data),
            });
        }

        if self.state == KeksState::SendKeyChallenge {
            if data.len() > 2 && data[1] != 0 {
                return Err(KeksError::ChallengeRejected {
                    hex: hex::encode(data),
                });
            }
            let certs = self.certs.as_ref().ok_or(KeksError::MissingCertificates)?;
            self.presponse = Some(sign_ecdsa_challenge(&certs.part_c, data)?);
            info!("Signed sensor 16-byte challenge with ECDSA P-256 (64-byte signature)");
            return Ok(true);
        }

        if self.state == KeksState::SendKeyChallengeOut {
            info!(
                "Sensor acknowledged ECDSA challenge signature: {}",
                hex::encode(data)
            );
            return Ok(true);
        }

        Ok(false)
    }

    /// Return `(auth_cmd, extra_data)` to send, or `None` when entering `GET_DATA` / terminal state.
    pub fn next_action(&mut self) -> Result<Option<(Option<Vec<u8>>, Option<Vec<u8>>)>, KeksError> {
        debug!("next_action in {:?}", self.state);

        match self.state {
            KeksState::RoundStart => {
                if self.remote_packets[2].is_some() || self.saved_key.is_some() {
                    self.state = KeksState::RequestAuth;
                    return Ok(Some((Some(self.make_auth_request_tx2()), None)));
                }
                self.state = KeksState::Round1;
                self.sequence += 1;
                Ok(Some((Some(vec![CMD_JPAKE, 0]), None)))
            }
            KeksState::Round1 => {
                self.state = KeksState::Round2;
                self.sequence += 1;
                Ok(Some((
                    Some(vec![CMD_JPAKE, 1]),
                    Some(self.make_round1_packet().to_bytes()),
                )))
            }
            KeksState::Round2 => {
                self.state = KeksState::Round3;
                self.sequence += 1;
                Ok(Some((
                    Some(vec![CMD_JPAKE, 2]),
                    Some(self.make_round2_packet().to_bytes()),
                )))
            }
            KeksState::Round3 => {
                self.state = KeksState::RequestAuth;
                let r3 = self.make_round3_packet().to_bytes();
                Ok(Some((Some(self.make_auth_request_tx2()), Some(r3))))
            }
            KeksState::RequestAuth => {
                self.state = KeksState::ChallengeReply;
                let remote_chal = self
                    .remote_challenge
                    .expect("remote_challenge set before ChallengeReply");
                let key = self.get_short_shared_key();
                let hash = aes_challenge_hash(&key, &remote_chal)?;
                let mut reply = Vec::with_capacity(9);
                reply.push(CMD_AUTH_CHAL);
                reply.extend_from_slice(&hash);
                Ok(Some((Some(reply), None)))
            }
            KeksState::ChallengeReply => {
                self.state = KeksState::Unknown;
                Ok(Some((Some(TIME_EXTENDED.to_vec()), None)))
            }
            KeksState::SendCert0 => {
                let len = self
                    .certs
                    .as_ref()
                    .ok_or(KeksError::MissingCertificates)?
                    .part_a
                    .len() as u32;
                self.state = KeksState::SendCert1;
                let mut cmd = Vec::with_capacity(6);
                cmd.push(CMD_CERT_INFO);
                cmd.push(0);
                cmd.extend_from_slice(&len.to_le_bytes());
                Ok(Some((Some(cmd), None)))
            }
            KeksState::SendCert1 => {
                let data = self
                    .certs
                    .as_ref()
                    .ok_or(KeksError::MissingCertificates)?
                    .part_a
                    .clone();
                self.state = KeksState::SendCert1Out;
                Ok(Some((None, Some(data))))
            }
            KeksState::SendCert1Out => {
                let len = self
                    .certs
                    .as_ref()
                    .ok_or(KeksError::MissingCertificates)?
                    .part_b
                    .len() as u32;
                self.state = KeksState::SendCert2;
                let mut cmd = Vec::with_capacity(6);
                cmd.push(CMD_CERT_INFO);
                cmd.push(1);
                cmd.extend_from_slice(&len.to_le_bytes());
                Ok(Some((Some(cmd), None)))
            }
            KeksState::SendCert2 => {
                let data = self
                    .certs
                    .as_ref()
                    .ok_or(KeksError::MissingCertificates)?
                    .part_b
                    .clone();
                self.state = KeksState::SendCert2Out;
                Ok(Some((None, Some(data))))
            }
            KeksState::SendCert2Out => {
                self.state = KeksState::SendKeyChallenge;
                let mut cmd = vec![0u8; 17];
                cmd[0] = CMD_SIGN_CHAL;
                OsRng.fill_bytes(&mut cmd[1..17]);
                Ok(Some((Some(cmd), None)))
            }
            KeksState::SendKeyChallenge => {
                let sig = self.presponse.expect("presponse set").to_vec();
                self.state = KeksState::SendKeyChallengeOut;
                Ok(Some((Some(CHALLENGE_OUT.to_vec()), Some(sig))))
            }
            KeksState::SendKeyChallengeOut | KeksState::Pairing => {
                self.state = KeksState::GetData;
                Ok(Some((Some(TIME_EXTENDED.to_vec()), None)))
            }
            KeksState::GetData | KeksState::GetData2 => {
                self.ready_for_data = true;
                self.state = KeksState::Unknown;
                Ok(None)
            }
            KeksState::BondFailure => {
                self.bond_failed = true;
                self.state = KeksState::Unknown;
                Ok(None)
            }
            KeksState::Init | KeksState::Unknown => Ok(None),
        }
    }
}
