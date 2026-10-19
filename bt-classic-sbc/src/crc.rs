//! SBC header CRC-8.

/// CRC-8 with polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x1D`) and initial
/// value `0x0F`, fed most-significant bit first.
pub(crate) struct Crc8 {
    value: u8,
}

impl Crc8 {
    pub(crate) const fn new() -> Self {
        Self { value: 0x0F }
    }

    pub(crate) fn update_bits(&mut self, value: u32, bits: u8) {
        let mut index = bits;
        while index > 0 {
            index -= 1;
            let bit = ((value >> index) & 1) as u8;
            let mix = bit ^ ((self.value >> 7) & 1);
            self.value <<= 1;
            if mix != 0 {
                self.value ^= 0x1D;
            }
        }
    }

    pub(crate) const fn value(&self) -> u8 {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
