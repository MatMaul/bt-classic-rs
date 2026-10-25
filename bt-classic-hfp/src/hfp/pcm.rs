//! A bounded PCM ring shared by both HFP roles.
//!
//! Samples are stored as signed 16-bit values so the same ring can carry
//! narrowband CVSD samples and wideband mSBC samples. Narrowband callers use
//! the 8-bit accessors on the facade, which scale to and from the high octet.

/// A fixed-capacity FIFO of 16-bit PCM samples.
pub(crate) struct PcmRing<const N: usize> {
    data: [i16; N],
    head: usize,
    len: usize,
}

impl<const N: usize> PcmRing<N> {
    pub(crate) const fn new() -> Self {
        Self {
            data: [0; N],
            head: 0,
            len: 0,
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    pub(crate) fn push(&mut self, sample: i16) -> Result<(), ()> {
        if self.len == N {
            return Err(());
        }
        let index = (self.head + self.len) % N;
        self.data[index] = sample;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn pop(&mut self) -> Option<i16> {
        if self.len == 0 {
            return None;
        }
        let sample = self.data[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        Some(sample)
    }

    pub(crate) fn copy_prefix(&self, out: &mut [i16]) {
        let count = out.len().min(self.len);
        for (index, slot) in out[..count].iter_mut().enumerate() {
            *slot = self.data[(self.head + index) % N];
        }
    }

    pub(crate) fn remove_prefix(&mut self, count: usize) {
        let count = count.min(self.len);
        self.head = (self.head + count) % N;
        self.len -= count;
        if self.len == 0 {
            self.head = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_wraps_and_preserves_order() {
        let mut queue = PcmRing::<8>::new();
        for sample in 1..=6 {
            queue.push(sample).unwrap();
        }
        queue.remove_prefix(4);
        for sample in 7..=10 {
            queue.push(sample).unwrap();
        }
        assert_eq!(queue.len(), 6);
        let mut copied = [0i16; 8];
        queue.copy_prefix(&mut copied[..6]);
        assert_eq!(&copied[..6], &[5, 6, 7, 8, 9, 10]);
        for expected in [5, 6, 7, 8, 9, 10] {
            assert_eq!(queue.pop(), Some(expected));
        }
        assert!(queue.is_empty());
    }
}
