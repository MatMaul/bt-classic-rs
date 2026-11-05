//! SBC header CRC-8.

/// CRC-8 with polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x1D`) and initial
/// value `0x0F`, fed most-significant bit first.
pub(crate) struct Crc8 {
    value: u8,
}

/// Four-bit remainder table for the bit-at-a-time recurrence.
///
/// `NIBBLE[index]` is the register after feeding the four bits of `index`
/// into an all-zero low nibble, i.e. four shift steps starting from
/// `index << 4`. Combined with a plain left shift it is the nibble-wise form of
/// the same CRC, so a four-bit field costs one lookup instead of four bit
/// steps.
const NIBBLE: [u8; 16] = nibble_table();

const fn nibble_table() -> [u8; 16] {
    let mut table = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        let mut value = (index as u8) << 4;
        let mut bit = 0;
        while bit < 4 {
            value = if value & 0x80 != 0 {
                (value << 1) ^ 0x1D
            } else {
                value << 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

impl Crc8 {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { value: 0x0F }
    }

    /// Feeds the low `bits` bits of `value`, most-significant bit first.
    pub(crate) fn update_bits(&mut self, value: u32, bits: u8) {
        let mut remaining = bits as u32;
        while remaining >= 4 {
            remaining -= 4;
            let nibble = ((value >> remaining) & 0xF) as usize;
            self.value = (self.value << 4) ^ NIBBLE[((self.value >> 4) as usize) ^ nibble];
        }
        // SBC's fields are multiples of four bits, so this loop only runs for a
        // caller that uses an unusual width. Keep it for generality.
        while remaining > 0 {
            remaining -= 1;
            let bit = ((value >> remaining) & 1) as u8;
            let mix = bit ^ (self.value >> 7);
            self.value <<= 1;
            if mix != 0 {
                self.value ^= 0x1D;
            }
        }
    }

    #[must_use]
    pub(crate) const fn value(&self) -> u8 {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The original bit-at-a-time recurrence, kept as the equivalence basis
    /// for the table-driven update.
    fn reference(mut value: u8, input: u32, bits: u8) -> u8 {
        let mut index = bits;
        while index > 0 {
            index -= 1;
            let bit = ((input >> index) & 1) as u8;
            let mix = bit ^ (value >> 7);
            value <<= 1;
            if mix != 0 {
                value ^= 0x1D;
            }
        }
        value
    }

    #[test]
    fn known_header_crc() {
        // A2DP 44.1 kHz joint stereo, 16 blocks, 8 subbands, bitpool 53.
        let mut crc = Crc8::new();
        crc.update_bits(0x33, 8);
        crc.update_bits(53, 8);
        // Joint-stereo mask and 32 zero scale factors.
        crc.update_bits(0, 8);
        for _ in 0..32 {
            crc.update_bits(0, 4);
        }
        assert_eq!(crc.value(), 0xBE);
    }

    #[test]
    fn nibble_update_matches_the_bit_recurrence() {
        let values = [
            0u32,
            1,
            0xF,
            0x10,
            0xABCD,
            0x8000_0000,
            0xA5A5_A5A5,
            0xFFFF_FFFF,
            0x1234_5678,
        ];
        for seed in 0..=u8::MAX {
            for bits in 0..=32u8 {
                for &value in &values {
                    let expected = reference(seed, value, bits);
                    let mut crc = Crc8 { value: seed };
                    crc.update_bits(value, bits);
                    assert_eq!(
                        crc.value(),
                        expected,
                        "seed={seed:#04x} bits={bits} value={value:#010x}"
                    );
                }
            }
        }
    }
}
