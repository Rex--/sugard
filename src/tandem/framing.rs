//! Tandem BLE packet framing, CRC-16, chunking, and multi-packet reassembly.
//!
//! Matches `Packetize.java`, `PacketArrayList.java`, `StreamPacketArrayList.java`,
//! and `Bytes.calculateCRC16` from `jwoglom/pumpX2`.

use thiserror::Error;

pub const DEFAULT_MAX_CHUNK_SIZE: usize = 18;
pub const HISTORY_LOG_STREAM_OPCODE: u8 = 0x81; // -127i8
pub const ERROR_RESPONSE_OPCODE: u8 = 77;

#[derive(Debug, Error)]
pub enum FramingError {
    #[error("packet too short: {0} bytes")]
    TooShort(usize),
    #[error("unexpected transaction id: got {got}, expected {expected}")]
    UnexpectedTxId { got: u8, expected: u8 },
    #[error("unexpected packets remaining: got {got}, expected {expected}")]
    UnexpectedRemaining { got: u8, expected: u8 },
    #[error("CRC-16 mismatch: computed {computed:02x?}, packet {packet:02x?}")]
    CrcMismatch { computed: [u8; 2], packet: [u8; 2] },
    #[error("cargo length mismatch: declared {declared}, assembled {assembled}")]
    LengthMismatch { declared: usize, assembled: usize },
}

#[rustfmt::skip]
const CRC_LOOKUP_TABLE: [u16; 256] = [
    0, 4129, 8258, 12387, 16516, 20645, 24774, 28903, 33032, 37161, 41290, 45419, 49548, 53677, 57806, 61935,
    4657, 528, 12915, 8786, 21173, 17044, 29431, 25302, 37689, 33560, 45947, 41818, 54205, 50076, 62463, 58334,
    9314, 13379, 1056, 5121, 25830, 29895, 17572, 21637, 42346, 46411, 34088, 38153, 58862, 62927, 50604, 54669,
    13907, 9842, 5649, 1584, 30423, 26358, 22165, 18100, 46939, 42874, 38681, 34616, 63455, 59390, 55197, 51132,
    18628, 22757, 26758, 30887, 2112, 6241, 10242, 14371, 51660, 55789, 59790, 63919, 35144, 39273, 43274, 47403,
    23285, 19156, 31415, 27286, 6769, 2640, 14899, 10770, 56317, 52188, 64447, 60318, 39801, 35672, 47931, 43802,
    27814, 31879, 19684, 23749, 11298, 15363, 3168, 7233, 60846, 64911, 52716, 56781, 44330, 48395, 36200, 40265,
    32407, 28342, 24277, 20212, 15891, 11826, 7761, 3696, 65439, 61374, 57309, 53244, 48923, 44858, 40793, 36728,
    37256, 33193, 45514, 41451, 53516, 49453, 61774, 57711, 4224, 161, 12482, 8419, 20484, 16421, 28742, 24679,
    33721, 37784, 41979, 46042, 49981, 54044, 58239, 62302, 689, 4752, 8947, 13010, 16949, 21012, 25207, 29270,
    46570, 42443, 38312, 34185, 62830, 58703, 54572, 50445, 13538, 9411, 5280, 1153, 29798, 25671, 21540, 17413,
    42971, 47098, 34713, 38840, 59231, 63358, 50973, 55100, 9939, 14066, 1681, 5808, 26199, 30326, 17941, 22068,
    55628, 51565, 63758, 59695, 39368, 35305, 47498, 43435, 22596, 18533, 30726, 26663, 6336, 2273, 14466, 10403,
    52093, 56156, 60223, 64286, 35833, 39896, 43963, 48026, 19061, 23124, 27191, 31254, 2801, 6864, 10931, 14994,
    64814, 60687, 56684, 52557, 48554, 44427, 40424, 36297, 31782, 27655, 23652, 19525, 15522, 11395, 7392, 3265,
    61215, 65342, 53085, 57212, 44955, 49082, 36825, 40952, 28183, 32310, 20053, 24180, 11923, 16050, 3793, 7920,
];

/// Tandem CRC-16 (CRC-16/CCITT-FALSE, returned in little-endian `[lo, hi]` byte order).
pub fn calculate_crc16(data: &[u8]) -> [u8; 2] {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        let idx = ((b as u16) ^ (crc >> 8)) & 0xFF;
        crc = (crc << 8) ^ CRC_LOOKUP_TABLE[idx as usize];
    }
    [(crc & 0xFF) as u8, ((crc >> 8) & 0xFF) as u8]
}

/// Encode an unsigned Tandem request message into 1 or more BLE characteristic write packets.
///
/// Wire layout before chunking:
/// `[opCode: u8][txId: u8][cargoLen: u8][cargo: cargoLen bytes][crc16_lo: u8][crc16_hi: u8]`
///
/// Each BLE write chunk is prefixed with `[packetsRemaining: u8][txId: u8]`.
pub fn packetize_unsigned(opcode: u8, tx_id: u8, cargo: &[u8], max_chunk_size: usize) -> Vec<Vec<u8>> {
    let chunk_size = max_chunk_size.max(1);
    let mut body = Vec::with_capacity(3 + cargo.len() + 2);
    body.push(opcode);
    body.push(tx_id);
    body.push(cargo.len() as u8);
    body.extend_from_slice(cargo);
    let crc = calculate_crc16(&body);
    body.extend_from_slice(&crc);

    let chunks: Vec<&[u8]> = body.chunks(chunk_size).collect();
    let total = chunks.len();
    let mut out = Vec::with_capacity(total);
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let remaining = (total - 1 - idx) as u8;
        let mut pkt = Vec::with_capacity(2 + chunk.len());
        pkt.push(remaining);
        pkt.push(tx_id);
        pkt.extend_from_slice(chunk);
        out.push(pkt);
    }
    out
}

/// Complete, CRC-validated Tandem response message reassembled from BLE notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTandemMessage {
    pub opcode: u8,
    pub tx_id: u8,
    pub cargo: Vec<u8>,
}

/// Stateful per-characteristic reassembler for multi-packet Tandem BLE notifications.
#[derive(Debug, Default)]
pub struct PacketAssembler {
    in_progress: Option<InFlight>,
}

#[derive(Debug)]
struct InFlight {
    tx_id: u8,
    opcode: u8,
    declared_len: usize,
    expected_remaining: u8,
    payload_and_crc: Vec<u8>,
}

impl PacketAssembler {
    pub fn new() -> Self {
        Self { in_progress: None }
    }

    pub fn reset(&mut self) {
        self.in_progress = None;
    }

    /// Feed one raw BLE notification packet.
    ///
    /// Returns `Ok(Some(msg))` when a complete message has been reassembled and CRC-verified,
    /// `Ok(None)` when more packets are still needed.
    pub fn feed(&mut self, packet: &[u8]) -> Result<Option<RawTandemMessage>, FramingError> {
        if packet.len() < 3 {
            self.in_progress = None;
            return Err(FramingError::TooShort(packet.len()));
        }
        let rem = packet[0] & 0x0F;
        let tx_id = packet[1];

        let state = match self.in_progress.as_mut() {
            None => {
                if packet.len() < 5 {
                    return Err(FramingError::TooShort(packet.len()));
                }
                let opcode = packet[2];
                let inner_tx = packet[3];
                if inner_tx != tx_id {
                    return Err(FramingError::UnexpectedTxId {
                        got: inner_tx,
                        expected: tx_id,
                    });
                }
                let declared_len = packet[4] as usize;
                let mut payload_and_crc = Vec::with_capacity(declared_len + 2);
                payload_and_crc.extend_from_slice(&packet[5..]);
                self.in_progress = Some(InFlight {
                    tx_id,
                    opcode,
                    declared_len,
                    expected_remaining: rem,
                    payload_and_crc,
                });
                self.in_progress.as_mut().unwrap()
            }
            Some(cur) => {
                if tx_id != cur.tx_id {
                    // Stale/interleaved message: if this looks like a fresh first packet, recover?
                    // Safer to error & reset so caller knows a frame was dropped.
                    let expected = cur.tx_id;
                    self.in_progress = None;
                    return Err(FramingError::UnexpectedTxId {
                        got: tx_id,
                        expected,
                    });
                }
                if rem != cur.expected_remaining {
                    let expected = cur.expected_remaining;
                    self.in_progress = None;
                    return Err(FramingError::UnexpectedRemaining { got: rem, expected });
                }
                cur.payload_and_crc.extend_from_slice(&packet[2..]);
                cur
            }
        };

        if rem > 0 {
            state.expected_remaining = rem - 1;
            return Ok(None);
        }

        // Complete! Take out and validate CRC-16.
        let done = self.in_progress.take().unwrap();
        if done.payload_and_crc.len() != done.declared_len + 2 {
            return Err(FramingError::LengthMismatch {
                declared: done.declared_len,
                assembled: done.payload_and_crc.len().saturating_sub(2),
            });
        }
        let cargo = &done.payload_and_crc[..done.declared_len];
        let pkt_crc = [
            done.payload_and_crc[done.declared_len],
            done.payload_and_crc[done.declared_len + 1],
        ];

        let mut msg_data = Vec::with_capacity(3 + cargo.len());
        msg_data.push(done.opcode);
        msg_data.push(done.tx_id);
        msg_data.push(done.declared_len as u8);
        msg_data.extend_from_slice(cargo);
        let computed = calculate_crc16(&msg_data);
        if computed != pkt_crc {
            return Err(FramingError::CrcMismatch {
                computed,
                packet: pkt_crc,
            });
        }

        Ok(Some(RawTandemMessage {
            opcode: done.opcode,
            tx_id: done.tx_id,
            cargo: cargo.to_vec(),
        }))
    }
}
