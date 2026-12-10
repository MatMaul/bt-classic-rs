//! Helpers for building and inspecting ERTM frames in integration tests.
//!
//! The core frame codec lives in `bt_classic_core::l2cap::ertm`, but it is
//! crate-private. Integration tests therefore need their own small encoder to
//! inject supervisory frames, corrupt an FCS, or inspect a frame the stack
//! produced.
#![allow(dead_code)]

/// An ERTM supervisory function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supervisory {
    /// Receive Ready.
    Rr,
    /// Reject: go-back-N recovery is requested.
    Rej,
    /// Receive Not Ready.
    Rnr,
    /// Selective Reject.
    Srej,
}

impl Supervisory {
    const fn raw(self) -> u16 {
        match self {
            Self::Rr => 0,
            Self::Rej => 1,
            Self::Rnr => 2,
            Self::Srej => 3,
        }
    }
}

/// Computes the 16-bit ERTM FCS.
///
/// This mirrors the stack's CRC-16 (`0xa001`, initial value zero) so injected
/// frames are accepted when they should be and rejected when deliberately
/// corrupted.
pub fn fcs(data: &[u8]) -> u16 {
    data.iter().fold(0u16, |mut crc, &byte| {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 0x0001 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
        crc
    })
}

/// Builds a complete L2CAP PDU carrying an ERTM control field.
///
/// `fcs_enabled` must match the channel's negotiated receive FCS setting.
pub fn pdu(cid: u16, control: u16, information: &[u8], fcs_enabled: bool) -> Vec<u8> {
    let mut pdu = Vec::with_capacity(6 + information.len() + 2);
    let length = 2 + information.len() + if fcs_enabled { 2 } else { 0 };
    pdu.extend_from_slice(&(length as u16).to_le_bytes());
    pdu.extend_from_slice(&cid.to_le_bytes());
    pdu.extend_from_slice(&control.to_le_bytes());
    pdu.extend_from_slice(information);
    if fcs_enabled {
        let value = fcs(&pdu);
        pdu.extend_from_slice(&value.to_le_bytes());
    }
    pdu
}

/// Builds an I-frame PDU.
pub fn i_frame(
    cid: u16,
    sar: u8,
    req_seq: u8,
    tx_seq: u8,
    final_bit: bool,
    information: &[u8],
    fcs_enabled: bool,
) -> Vec<u8> {
    let control = (u16::from(sar) << 14)
        | (u16::from(req_seq) << 8)
        | (u16::from(final_bit) << 7)
        | (u16::from(tx_seq) << 1);
    pdu(cid, control, information, fcs_enabled)
}

/// Builds a supervisory frame PDU.
pub fn s_frame(
    cid: u16,
    function: Supervisory,
    req_seq: u8,
    poll: bool,
    final_bit: bool,
    fcs_enabled: bool,
) -> Vec<u8> {
    let control = 0x0001
        | (function.raw() << 2)
        | (u16::from(poll) << 4)
        | (u16::from(final_bit) << 7)
        | (u16::from(req_seq) << 8);
    pdu(cid, control, &[], fcs_enabled)
}

/// Flips every bit of the final FCS octet so the frame fails verification.
pub fn corrupt_fcs(pdu: &mut [u8]) {
    if let Some(last) = pdu.last_mut() {
        *last ^= 0xff;
    }
}

/// Returns the enhanced control field of an encoded PDU.
pub fn control(pdu: &[u8]) -> u16 {
    u16::from_le_bytes([pdu[4], pdu[5]])
}

/// Returns whether an encoded PDU is a supervisory frame.
pub fn is_supervisory(pdu: &[u8]) -> bool {
    control(pdu) & 0x0001 != 0
}

/// Returns the supervisory function of an encoded PDU, if it is an S-frame.
pub fn supervisory_function(pdu: &[u8]) -> Option<Supervisory> {
    if !is_supervisory(pdu) {
        return None;
    }
    Some(match (control(pdu) >> 2) & 0x0003 {
        0 => Supervisory::Rr,
        1 => Supervisory::Rej,
        2 => Supervisory::Rnr,
        _ => Supervisory::Srej,
    })
}

/// Returns the transmit sequence number of an encoded I-frame.
pub fn tx_seq(pdu: &[u8]) -> u8 {
    ((control(pdu) >> 1) & 0x003f) as u8
}

/// Returns the request sequence number of an encoded I-frame or S-frame.
pub fn req_seq(pdu: &[u8]) -> u8 {
    ((control(pdu) >> 8) & 0x003f) as u8
}

/// Returns the poll (P) bit of an encoded PDU.
pub fn poll(pdu: &[u8]) -> bool {
    control(pdu) & 0x0010 != 0
}

/// Returns the final (F) bit of an encoded PDU.
pub fn final_bit(pdu: &[u8]) -> bool {
    control(pdu) & 0x0080 != 0
}

/// Returns the information-field length of an encoded PDU.
pub fn information_len(pdu: &[u8], fcs_enabled: bool) -> usize {
    let length = usize::from(u16::from_le_bytes([pdu[0], pdu[1]]));
    length - 2 - usize::from(fcs_enabled) * 2
}
