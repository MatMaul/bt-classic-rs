//! A small fixed-capacity byte ring used for AT output.

/// A bounded FIFO of bytes.
pub(crate) struct ByteQueue<const N: usize> {
    data: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> ByteQueue<N> {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            data: [0; N],
            head: 0,
            len: 0,
        }
    }

    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[u8] {
        let end = self.head + self.len;
        if end <= N {
            &self.data[self.head..end]
        } else {
            &self.data[self.head..N]
        }
    }

    pub(crate) fn push(&mut self, byte: u8) -> Result<(), ()> {
        if self.len == N {
            return Err(());
        }
        let index = (self.head + self.len) % N;
        self.data[index] = byte;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn push_slice(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if bytes.len() > N - self.len {
            return Err(());
        }
        for &byte in bytes {
            self.push(byte)?;
        }
        Ok(())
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
        let mut queue = ByteQueue::<8>::new();
        queue.push_slice(&[1, 2, 3, 4, 5, 6]).unwrap();
        queue.remove_prefix(4);
        queue.push_slice(&[7, 8]).unwrap();
        assert_eq!(queue.len(), 4);
        assert_eq!(queue.as_slice(), &[5, 6, 7, 8]);
        queue.clear();
        assert_eq!(queue.len(), 0);
    }
}
