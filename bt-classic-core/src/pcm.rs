//! Caller-provided PCM storage shared by the audio profiles.
//!
//! A2DP and HFP/HSP both buffer samples in bounded rings. The ring storage is
//! borrowed from the application instead of embedded in the facade, so the
//! application decides where the samples live: inline in a `static`, in a
//! `StaticCell`, in a heap allocation, or in a memory region a DMA controller
//! can reach. The profile never allocates, copies, or relocates the storage,
//! and the ring capacity is simply the length of the slice.
//!
//! [`PcmBuffers`] groups the transmit and receive slices a facade takes.
//! [`PcmRing`] is the bounded FIFO over one slice. The same types serve 16-bit
//! HFP and A2DP samples and 8-bit HSP samples.
//!
//! With the `alloc` feature, `PcmBuffers::leaked` allocates a pair once and
//! hands out `'static` storage, which keeps application code free of explicit
//! buffer fields.

/// Caller-provided transmit and receive PCM buffers.
///
/// The facade borrows both slices for its lifetime, so the buffers outlive the
/// facade. Each slice is the full capacity of its ring.
///
/// With the `alloc` feature, `Self::leaked` is a convenience for applications
/// that never drop the stack and let the allocator own the buffers.
pub struct PcmBuffers<'a, T> {
    tx: &'a mut [T],
    rx: &'a mut [T],
}

impl<'a, T> PcmBuffers<'a, T> {
    /// Wraps a transmit and a receive slice.
    ///
    /// The two slices do not have to be the same length; each ring is bounded by
    /// its own slice. An empty slice is accepted and makes that ring reject
    /// every write while reads return nothing.
    #[must_use]
    pub const fn new(tx: &'a mut [T], rx: &'a mut [T]) -> Self {
        Self { tx, rx }
    }

    /// The transmit ring capacity, in samples.
    #[must_use]
    pub const fn tx_capacity(&self) -> usize {
        self.tx.len()
    }

    /// The receive ring capacity, in samples.
    #[must_use]
    pub const fn rx_capacity(&self) -> usize {
        self.rx.len()
    }

    /// Splits the pair into its transmit and receive slices.
    #[must_use]
    pub fn into_parts(self) -> (&'a mut [T], &'a mut [T]) {
        (self.tx, self.rx)
    }
}

#[cfg(feature = "alloc")]
fn leaked_slice<T>(len: usize) -> &'static mut [T]
where
    T: Copy + Default,
{
    alloc::boxed::Box::leak(alloc::vec![T::default(); len].into_boxed_slice())
}

#[cfg(feature = "alloc")]
impl<T> PcmBuffers<'static, T>
where
    T: Copy + Default,
{
    /// Allocates a zeroed transmit and receive pair and leaks it.
    ///
    /// The returned buffers are `'static`, so a facade borrowing them can be
    /// stored anywhere. The memory is intentionally never freed: use this when
    /// the facade lives for the whole program (or for tests), not for
    /// repeatedly created and dropped stacks. Requires a global allocator.
    #[must_use]
    pub fn leaked(tx_len: usize, rx_len: usize) -> Self {
        Self::new(leaked_slice(tx_len), leaked_slice(rx_len))
    }
}

/// A bounded FIFO of `T` samples over a caller-provided slice.
///
/// The storage is borrowed for the ring's lifetime. A shorter slice means a
/// smaller ring, and an empty slice is safe: pushes fail and reads return
/// nothing instead of dividing by zero.
pub struct PcmRing<'a, T> {
    data: &'a mut [T],
    head: usize,
    len: usize,
}

impl<'a, T: Copy> PcmRing<'a, T> {
    /// Wraps a slice as an empty ring.
    #[must_use]
    pub const fn new(data: &'a mut [T]) -> Self {
        Self {
            data,
            head: 0,
            len: 0,
        }
    }

    /// Number of buffered samples.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the ring holds no samples.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The ring capacity, which is the length of the backing slice.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.data.len()
    }

    /// Discards every buffered sample without touching the storage.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Appends a sample, or returns it when the ring is full.
    pub fn push_back(&mut self, item: T) -> Result<(), T> {
        if self.len == self.capacity() {
            return Err(item);
        }
        let index = (self.head + self.len) % self.capacity();
        self.data[index] = item;
        self.len += 1;
        Ok(())
    }

    /// Removes and returns the oldest sample.
    pub fn pop_front(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.data[self.head];
        self.head = (self.head + 1) % self.capacity();
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        Some(item)
    }

    /// Copies up to `out.len()` samples from the front without removing them.
    ///
    /// The buffered samples are at most two contiguous spans of the backing
    /// slice, so this copies each span whole instead of walking the ring one
    /// sample at a time.
    pub fn copy_prefix(&self, out: &mut [T]) {
        let count = out.len().min(self.len);
        let first = count.min(self.capacity() - self.head);
        out[..first].copy_from_slice(&self.data[self.head..self.head + first]);
        out[first..count].copy_from_slice(&self.data[..count - first]);
    }

    /// Copies up to `out.len()` samples from the front into `out`, removing
    /// them, and fills the rest of `out` with `fill` when the ring runs short.
    ///
    /// This is the bulk form of calling [`Self::pop_front`] in a loop, and the
    /// padding matches `pop_front().unwrap_or(fill)` so a caller that fills
    /// underruns with a constant reads the same samples in one pass.
    pub fn copy_out(&mut self, out: &mut [T], fill: T) {
        let count = out.len().min(self.len);
        self.copy_prefix(&mut out[..count]);
        out[count..].fill(fill);
        self.remove_prefix(count);
    }

    /// Appends up to `items.len()` samples and returns how many were accepted.
    ///
    /// This is the bulk form of calling [`Self::push_back`] in a loop, and it
    /// stops at the same point: the first sample that does not fit is left
    /// unwritten. The accepted samples are at most two contiguous spans of the
    /// backing slice, so each span is copied whole.
    #[must_use]
    pub fn push_slice(&mut self, items: &[T]) -> usize {
        let count = items.len().min(self.capacity() - self.len);
        if count == 0 {
            return 0;
        }
        let capacity = self.capacity();
        let start = (self.head + self.len) % capacity;
        let first = count.min(capacity - start);
        self.data[start..start + first].copy_from_slice(&items[..first]);
        self.data[..count - first].copy_from_slice(&items[first..count]);
        self.len += count;
        count
    }

    /// Removes up to `count` samples from the front.
    pub fn remove_prefix(&mut self, count: usize) {
        let count = count.min(self.len);
        if count == 0 {
            return;
        }
        self.head = (self.head + count) % self.capacity();
        self.len -= count;
        if self.len == 0 {
            self.head = 0;
        }
    }

    /// Truncates the ring to at most `len` samples, dropping samples from the
    /// back.
    ///
    /// This is the rollback counterpart to [`Self::push_back`] and
    /// [`Self::push_slice`]: if a multi-step producer records the length before
    /// writing, it can undo a partial write without disturbing the samples it
    /// did not append.
    pub fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        self.len = len;
        if self.len == 0 {
            self.head = 0;
        }
    }
}

#[cfg(feature = "alloc")]
impl<T> PcmRing<'static, T>
where
    T: Copy + Default,
{
    /// Allocates a zeroed ring and leaks its storage.
    ///
    /// The returned ring is `'static`, so it can be stored next to the facade
    /// borrowing it. Like `PcmBuffers::leaked`, the memory is never freed.
    #[must_use]
    pub fn leaked(len: usize) -> Self {
        Self::new(leaked_slice(len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_wraps_and_preserves_order() {
        let mut storage = [0i16; 8];
        let mut queue = PcmRing::new(&mut storage);
        for sample in 1..=6 {
            queue.push_back(sample).unwrap();
        }
        queue.remove_prefix(4);
        for sample in 7..=10 {
            queue.push_back(sample).unwrap();
        }
        assert_eq!(queue.len(), 6);
        let mut copied = [0i16; 8];
        queue.copy_prefix(&mut copied[..6]);
        assert_eq!(&copied[..6], &[5, 6, 7, 8, 9, 10]);
        for expected in [5, 6, 7, 8, 9, 10] {
            assert_eq!(queue.pop_front(), Some(expected));
        }
        assert!(queue.is_empty());
    }

    #[test]
    fn copy_out_drains_the_ring_and_pads_the_tail() {
        let mut storage = [0i16; 8];
        let mut queue = PcmRing::new(&mut storage);
        for sample in 1..=6 {
            queue.push_back(sample).unwrap();
        }
        queue.remove_prefix(4);
        for sample in 7..=10 {
            queue.push_back(sample).unwrap();
        }

        let mut out = [-1i16; 8];
        queue.copy_out(&mut out, 0);
        assert_eq!(out, [5, 6, 7, 8, 9, 10, 0, 0]);
        assert!(queue.is_empty());
    }

    #[test]
    fn copy_out_reads_partially_and_keeps_the_rest() {
        let mut storage = [0i16; 8];
        let mut queue = PcmRing::new(&mut storage);
        for sample in 1..=6 {
            queue.push_back(sample).unwrap();
        }
        queue.remove_prefix(4);
        for sample in 7..=10 {
            queue.push_back(sample).unwrap();
        }

        let mut out = [0i16; 3];
        queue.copy_out(&mut out, 0);
        assert_eq!(out, [5, 6, 7]);
        let mut rest = [0i16; 3];
        queue.copy_out(&mut rest, 0);
        assert_eq!(rest, [8, 9, 10]);
        assert!(queue.is_empty());
    }

    #[test]
    fn copy_out_on_an_empty_ring_fills_everything() {
        let mut storage = [0i16; 4];
        let mut queue = PcmRing::new(&mut storage);
        let mut out = [7i16; 3];
        queue.copy_out(&mut out, -1);
        assert_eq!(out, [-1, -1, -1]);
        assert!(queue.is_empty());

        let mut empty: [i16; 0] = [];
        let mut queue = PcmRing::new(&mut empty);
        let mut out = [7i16; 1];
        queue.copy_out(&mut out, -1);
        assert_eq!(out, [-1]);
    }

    #[test]
    fn push_slice_wraps_and_reports_what_fit() {
        let mut storage = [0i16; 8];
        let mut queue = PcmRing::new(&mut storage);
        assert_eq!(queue.push_slice(&[1, 2, 3, 4, 5, 6]), 6);
        queue.remove_prefix(4);
        assert_eq!(queue.push_slice(&[7, 8, 9, 10]), 4);
        assert_eq!(queue.len(), 6);
        assert_eq!(queue.push_slice(&[11, 12, 13]), 2);
        assert_eq!(queue.len(), 8);

        let mut copied = [0i16; 8];
        queue.copy_prefix(&mut copied);
        assert_eq!(copied, [5, 6, 7, 8, 9, 10, 11, 12]);
    }

    #[test]
    fn truncate_drops_only_the_tail() {
        let mut storage = [0i16; 8];
        let mut queue = PcmRing::new(&mut storage);
        assert_eq!(queue.push_slice(&[1, 2, 3, 4, 5]), 5);
        queue.remove_prefix(2);
        assert_eq!(queue.push_slice(&[6, 7]), 2);
        assert_eq!(queue.len(), 5);
        queue.truncate(3);
        assert_eq!(queue.len(), 3);
        let mut out = [0i16; 3];
        queue.copy_prefix(&mut out);
        assert_eq!(out, [3, 4, 5]);
        queue.truncate(10);
        assert_eq!(queue.len(), 3, "truncate past the end is a no-op");
        queue.truncate(0);
        assert!(queue.is_empty());
        assert_eq!(queue.push_slice(&[8, 9]), 2);
        assert_eq!(queue.pop_front(), Some(8));
    }

    #[test]
    fn empty_storage_is_safe() {
        let mut storage: [i16; 0] = [];
        let mut queue = PcmRing::new(&mut storage);
        assert_eq!(queue.capacity(), 0);
        assert_eq!(queue.push_back(1), Err(1));
        assert_eq!(queue.pop_front(), None);
        let mut out = [0i16; 1];
        queue.copy_prefix(&mut out);
        queue.remove_prefix(1);
        assert_eq!(queue.push_slice(&[1]), 0);
        assert!(queue.is_empty());
    }

    #[test]
    fn capacity_tracks_the_slice() {
        let mut tx = [0i16; 3];
        let mut rx = [0i16; 5];
        let buffers = PcmBuffers::new(&mut tx, &mut rx);
        assert_eq!(buffers.tx_capacity(), 3);
        assert_eq!(buffers.rx_capacity(), 5);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn leaked_buffers_are_usable() {
        let buffers = PcmBuffers::leaked(4, 8);
        assert_eq!(buffers.tx_capacity(), 4);
        assert_eq!(buffers.rx_capacity(), 8);
        let (tx, rx) = buffers.into_parts();
        let mut ring = PcmRing::new(tx);
        assert_eq!(ring.push_back(1), Ok(()));
        assert_eq!(ring.len(), 1);
        assert_eq!(rx.len(), 8);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn leaked_ring_is_usable() {
        let mut ring = PcmRing::leaked(2);
        assert_eq!(ring.capacity(), 2);
        assert_eq!(ring.push_back(7), Ok(()));
        assert_eq!(ring.push_back(8), Ok(()));
        assert_eq!(ring.push_back(9), Err(9));
        assert_eq!(ring.pop_front(), Some(7));
    }
}
