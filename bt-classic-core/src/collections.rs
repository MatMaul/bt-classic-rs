//! Bounded collections with a selectable backing store.
//!
//! The stack uses these types instead of depending on a particular collection
//! crate directly. Without the `alloc` feature they are re-exports of
//! `heapless` containers, whose storage is inline and whose capacity `N` is
//! therefore resident for the whole lifetime of the value.
//!
//! With the `alloc` feature they are thin wrappers around `alloc::vec::Vec`,
//! `alloc::collections::VecDeque`, and `alloc::string::String`. Storage is
//! heap-allocated lazily as the collection grows, so an idle stack no longer
//! carries every buffer inline. The capacity bound `N` and the fallible API are
//! unchanged: `push` still refuses to grow past `N`, `resize` still fails past
//! `N`, and an allocation failure is reported through the same error value.
//! Protocol behaviour, queue overflow handling, and failure modes are therefore
//! identical in both builds; only the storage location differs.
//!
//! Enabling `alloc` requires a global allocator in the final binary, exactly
//! like any other `alloc` user. The library crates stay `no_std`.

// The re-export below is feature-gated, which Cargo's unused-dependency lint
// does not account for when `alloc` is enabled. Reference the crate in every
// configuration so the dependency is still seen as used.
#[allow(unused_imports)]
use heapless as _;

#[cfg(not(feature = "alloc"))]
pub use heapless::{CapacityError, Deque, String, Vec};

#[cfg(feature = "alloc")]
mod alloc_backend {
    use alloc::collections::VecDeque;
    use alloc::collections::vec_deque;
    use alloc::string::String as AllocString;
    use alloc::vec::{self, Vec as AllocVec};
    use core::ops::{Deref, DerefMut};

    /// The collection could not grow: either `N` was reached or the allocator
    /// refused the reservation.
    ///
    /// This mirrors `heapless::CapacityError` so call sites do not change
    /// between builds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CapacityError;

    // ---- Vec ----

    /// A growable vector bounded by `N` elements.
    ///
    /// Under `alloc` the elements live on the heap; the bound is enforced by
    /// this wrapper on every operation that can grow the vector.
    #[derive(Clone, derive_more::Debug)]
    #[debug(bound(T: core::fmt::Debug))]
    #[debug("{:?}", self.as_slice())]
    pub struct Vec<T, const N: usize> {
        inner: AllocVec<T>,
    }

    impl<T, const N: usize> Vec<T, N> {
        /// Creates an empty vector. Does not allocate.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                inner: AllocVec::new(),
            }
        }

        /// Copies a slice into a new vector.
        pub fn from_slice(other: &[T]) -> Result<Self, CapacityError>
        where
            T: Clone,
        {
            if other.len() > N {
                return Err(CapacityError);
            }
            let mut inner = AllocVec::new();
            inner.try_reserve(other.len()).map_err(|_| CapacityError)?;
            inner.extend_from_slice(other);
            Ok(Self { inner })
        }

        /// The capacity bound `N`.
        ///
        /// This is the maximum length the vector may reach, like
        /// `heapless::Vec::capacity`.
        #[must_use]
        pub const fn capacity(&self) -> usize {
            N
        }

        /// Number of elements.
        #[must_use]
        pub fn len(&self) -> usize {
            self.inner.len()
        }

        /// Whether the vector is empty.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.inner.is_empty()
        }

        /// Whether the vector has reached `N`.
        #[must_use]
        pub fn is_full(&self) -> bool {
            self.inner.len() >= N
        }

        /// Appends an element, or returns it when the vector is full.
        pub fn push(&mut self, item: T) -> Result<(), T> {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push(item);
            Ok(())
        }

        /// Removes and returns the last element.
        pub fn pop(&mut self) -> Option<T> {
            self.inner.pop()
        }

        /// Inserts an element at `index`, or returns it when the vector is full.
        ///
        /// Panics when `index > len`, like the underlying vector.
        pub fn insert(&mut self, index: usize, element: T) -> Result<(), T> {
            if self.inner.len() >= N {
                return Err(element);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(element);
            }
            self.inner.insert(index, element);
            Ok(())
        }

        /// Removes the element at `index`, shifting the rest left.
        #[must_use]
        pub fn remove(&mut self, index: usize) -> T {
            self.inner.remove(index)
        }

        /// Removes the element at `index` by swapping it with the last one.
        #[must_use]
        pub fn swap_remove(&mut self, index: usize) -> T {
            self.inner.swap_remove(index)
        }

        /// Appends a slice, or fails when it does not fit.
        pub fn extend_from_slice(&mut self, other: &[T]) -> Result<(), CapacityError>
        where
            T: Clone,
        {
            let new_len = self
                .inner
                .len()
                .checked_add(other.len())
                .ok_or(CapacityError)?;
            if new_len > N {
                return Err(CapacityError);
            }
            if other.is_empty() {
                return Ok(());
            }
            self.inner
                .try_reserve(other.len())
                .map_err(|_| CapacityError)?;
            self.inner.extend_from_slice(other);
            Ok(())
        }

        /// Resizes to `new_len`, filling with clones of `value`.
        pub fn resize(&mut self, new_len: usize, value: T) -> Result<(), CapacityError>
        where
            T: Clone,
        {
            if new_len > N {
                return Err(CapacityError);
            }
            if new_len > self.inner.len() {
                self.inner
                    .try_reserve(new_len - self.inner.len())
                    .map_err(|_| CapacityError)?;
            }
            self.inner.resize(new_len, value);
            Ok(())
        }

        /// Resizes to `new_len`, filling with `T::default()`.
        pub fn resize_default(&mut self, new_len: usize) -> Result<(), CapacityError>
        where
            T: Default + Clone,
        {
            self.resize(new_len, T::default())
        }

        /// Shortens the vector to `len`.
        pub fn truncate(&mut self, len: usize) {
            self.inner.truncate(len);
        }

        /// Removes every element.
        pub fn clear(&mut self) {
            self.inner.clear();
        }

        /// The elements as a slice.
        #[must_use]
        pub fn as_slice(&self) -> &[T] {
            self.inner.as_slice()
        }

        /// The elements as a mutable slice.
        #[must_use]
        pub fn as_mut_slice(&mut self) -> &mut [T] {
            self.inner.as_mut_slice()
        }

        /// Retains only the elements for which `f` returns `true`.
        pub fn retain<F>(&mut self, f: F)
        where
            F: FnMut(&T) -> bool,
        {
            self.inner.retain(f);
        }

        /// Retains only the elements for which `f` returns `true`, allowing
        /// mutation.
        pub fn retain_mut<F>(&mut self, f: F)
        where
            F: FnMut(&mut T) -> bool,
        {
            self.inner.retain_mut(f);
        }

        /// Iterates over the elements.
        pub fn iter(&self) -> core::slice::Iter<'_, T> {
            self.inner.iter()
        }

        /// Iterates mutably over the elements.
        pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, T> {
            self.inner.iter_mut()
        }

        /// Removes a range and returns an iterator over it.
        #[must_use]
        pub fn drain<R>(&mut self, range: R) -> vec::Drain<'_, T>
        where
            R: core::ops::RangeBounds<usize>,
        {
            self.inner.drain(range)
        }
    }

    impl<T, const N: usize> Default for Vec<T, N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<T, const N: usize> Deref for Vec<T, N> {
        type Target = [T];

        fn deref(&self) -> &Self::Target {
            self.as_slice()
        }
    }

    impl<T, const N: usize> DerefMut for Vec<T, N> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.as_mut_slice()
        }
    }

    impl<T, const N: usize> AsRef<[T]> for Vec<T, N> {
        fn as_ref(&self) -> &[T] {
            self.as_slice()
        }
    }

    impl<T, const N: usize> AsMut<[T]> for Vec<T, N> {
        fn as_mut(&mut self) -> &mut [T] {
            self.as_mut_slice()
        }
    }

    impl<T, const N: usize> FromIterator<T> for Vec<T, N> {
        fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
            let mut vec = Self::new();
            for item in iter {
                vec.push(item).ok().expect("Vec::from_iter overflow");
            }
            vec
        }
    }

    impl<T, const N: usize> IntoIterator for Vec<T, N> {
        type Item = T;
        type IntoIter = vec::IntoIter<T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.into_iter()
        }
    }

    impl<'a, T, const N: usize> IntoIterator for &'a Vec<T, N> {
        type Item = &'a T;
        type IntoIter = core::slice::Iter<'a, T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.iter()
        }
    }

    impl<'a, T, const N: usize> IntoIterator for &'a mut Vec<T, N> {
        type Item = &'a mut T;
        type IntoIter = core::slice::IterMut<'a, T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.iter_mut()
        }
    }

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<Vec<T, M>> for Vec<T, N> {
        fn eq(&self, other: &Vec<T, M>) -> bool {
            self.as_slice() == other.as_slice()
        }
    }

    impl<T: Eq, const N: usize> Eq for Vec<T, N> {}

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<[T; M]> for Vec<T, N> {
        fn eq(&self, other: &[T; M]) -> bool {
            self.as_slice() == other
        }
    }

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<&[T; M]> for Vec<T, N> {
        fn eq(&self, other: &&[T; M]) -> bool {
            self.as_slice() == *other
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq<[T]> for Vec<T, N> {
        fn eq(&self, other: &[T]) -> bool {
            self.as_slice() == other
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq<&[T]> for Vec<T, N> {
        fn eq(&self, other: &&[T]) -> bool {
            self.as_slice() == *other
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq<&mut [T]> for Vec<T, N> {
        fn eq(&self, other: &&mut [T]) -> bool {
            self.as_slice() == *other
        }
    }

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<Vec<T, N>> for [T; M] {
        fn eq(&self, other: &Vec<T, N>) -> bool {
            self.as_slice() == other.as_slice()
        }
    }

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<Vec<T, N>> for &[T; M] {
        fn eq(&self, other: &Vec<T, N>) -> bool {
            (*self).as_slice() == other.as_slice()
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq<Vec<T, N>> for [T] {
        fn eq(&self, other: &Vec<T, N>) -> bool {
            self == other.as_slice()
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq<Vec<T, N>> for &[T] {
        fn eq(&self, other: &Vec<T, N>) -> bool {
            *self == other.as_slice()
        }
    }

    // ---- Deque ----

    /// A double-ended queue bounded by `N` elements.
    #[derive(Clone, derive_more::Debug)]
    #[debug(bound(T: core::fmt::Debug))]
    #[debug("{:?}", self.inner)]
    pub struct Deque<T, const N: usize> {
        inner: VecDeque<T>,
    }

    impl<T, const N: usize> Deque<T, N> {
        /// Creates an empty deque. Does not allocate.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                inner: VecDeque::new(),
            }
        }

        /// The capacity bound `N`.
        #[must_use]
        pub const fn capacity(&self) -> usize {
            N
        }

        /// Number of elements.
        #[must_use]
        pub fn len(&self) -> usize {
            self.inner.len()
        }

        /// Whether the deque is empty.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.inner.is_empty()
        }

        /// Whether the deque has reached `N`.
        #[must_use]
        pub fn is_full(&self) -> bool {
            self.inner.len() >= N
        }

        /// Removes every element.
        pub fn clear(&mut self) {
            self.inner.clear();
        }

        /// Appends an element, or returns it when the deque is full.
        pub fn push_back(&mut self, item: T) -> Result<(), T> {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push_back(item);
            Ok(())
        }

        /// Prepends an element, or returns it when the deque is full.
        pub fn push_front(&mut self, item: T) -> Result<(), T> {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push_front(item);
            Ok(())
        }

        /// Removes and returns the front element.
        pub fn pop_front(&mut self) -> Option<T> {
            self.inner.pop_front()
        }

        /// Removes and returns the back element.
        pub fn pop_back(&mut self) -> Option<T> {
            self.inner.pop_back()
        }

        /// The front element.
        pub fn front(&self) -> Option<&T> {
            self.inner.front()
        }

        /// The front element, mutably.
        pub fn front_mut(&mut self) -> Option<&mut T> {
            self.inner.front_mut()
        }

        /// The back element.
        pub fn back(&self) -> Option<&T> {
            self.inner.back()
        }

        /// The back element, mutably.
        pub fn back_mut(&mut self) -> Option<&mut T> {
            self.inner.back_mut()
        }

        /// The first element.
        pub fn first(&self) -> Option<&T> {
            self.inner.front()
        }

        /// The last element.
        pub fn last(&self) -> Option<&T> {
            self.inner.back()
        }

        /// The element at `index`.
        pub fn get(&self, index: usize) -> Option<&T> {
            self.inner.get(index)
        }

        /// The element at `index`, mutably.
        pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
            self.inner.get_mut(index)
        }

        /// Iterates from front to back.
        #[must_use]
        pub fn iter(&self) -> vec_deque::Iter<'_, T> {
            self.inner.iter()
        }

        /// Iterates mutably from front to back.
        pub fn iter_mut(&mut self) -> vec_deque::IterMut<'_, T> {
            self.inner.iter_mut()
        }

        /// Retains only the elements for which `f` returns `true`.
        pub fn retain<F>(&mut self, f: F)
        where
            F: FnMut(&T) -> bool,
        {
            self.inner.retain(f);
        }

        /// Shortens the deque to `len`.
        pub fn truncate(&mut self, len: usize) {
            self.inner.truncate(len);
        }

        /// Removes the element at `index`.
        pub fn remove(&mut self, index: usize) -> Option<T> {
            self.inner.remove(index)
        }

        /// Removes the element at `index` by swapping it with the back.
        pub fn swap_remove_back(&mut self, index: usize) -> Option<T> {
            self.inner.swap_remove_back(index)
        }

        /// Removes the element at `index` by swapping it with the front.
        pub fn swap_remove_front(&mut self, index: usize) -> Option<T> {
            self.inner.swap_remove_front(index)
        }

        /// Returns the contents as a contiguous slice.
        #[must_use]
        pub fn make_contiguous(&mut self) -> &mut [T] {
            self.inner.make_contiguous()
        }
    }

    impl<T, const N: usize> Default for Deque<T, N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<T: PartialEq, const N: usize, const M: usize> PartialEq<Deque<T, M>> for Deque<T, N> {
        fn eq(&self, other: &Deque<T, M>) -> bool {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }

    impl<T: Eq, const N: usize> Eq for Deque<T, N> {}

    impl<T, const N: usize> IntoIterator for Deque<T, N> {
        type Item = T;
        type IntoIter = vec_deque::IntoIter<T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.into_iter()
        }
    }

    impl<'a, T, const N: usize> IntoIterator for &'a Deque<T, N> {
        type Item = &'a T;
        type IntoIter = vec_deque::Iter<'a, T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.iter()
        }
    }

    impl<'a, T, const N: usize> IntoIterator for &'a mut Deque<T, N> {
        type Item = &'a mut T;
        type IntoIter = vec_deque::IterMut<'a, T>;

        fn into_iter(self) -> Self::IntoIter {
            self.inner.iter_mut()
        }
    }

    // ---- String ----

    /// A UTF-8 string bounded by `N` bytes.
    #[derive(Clone, Default, derive_more::Debug, derive_more::Display)]
    #[debug("{:?}", self.as_str())]
    #[display("{}", self.as_str())]
    pub struct String<const N: usize> {
        inner: AllocString,
    }

    impl<const N: usize> String<N> {
        /// Creates an empty string. Does not allocate.
        #[must_use]
        pub const fn new() -> Self {
            Self {
                inner: AllocString::new(),
            }
        }

        /// Number of bytes.
        #[must_use]
        pub fn len(&self) -> usize {
            self.inner.len()
        }

        /// Whether the string is empty.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.inner.is_empty()
        }

        /// Appends a string slice, or fails when it does not fit.
        pub fn push_str(&mut self, string: &str) -> Result<(), CapacityError> {
            let new_len = self
                .inner
                .len()
                .checked_add(string.len())
                .ok_or(CapacityError)?;
            if new_len > N {
                return Err(CapacityError);
            }
            if string.is_empty() {
                return Ok(());
            }
            self.inner
                .try_reserve(string.len())
                .map_err(|_| CapacityError)?;
            self.inner.push_str(string);
            Ok(())
        }

        /// Appends a character, or fails when it does not fit.
        pub fn push(&mut self, c: char) -> Result<(), CapacityError> {
            let mut buffer = [0u8; 4];
            self.push_str(c.encode_utf8(&mut buffer))
        }

        /// The contents as a string slice.
        #[must_use]
        pub fn as_str(&self) -> &str {
            self.inner.as_str()
        }

        /// The contents as bytes.
        #[must_use]
        pub fn as_bytes(&self) -> &[u8] {
            self.inner.as_bytes()
        }

        /// Shortens the string to `new_len` bytes.
        ///
        /// Panics when `new_len` is not a character boundary.
        pub fn truncate(&mut self, new_len: usize) {
            self.inner.truncate(new_len);
        }

        /// Removes every byte.
        pub fn clear(&mut self) {
            self.inner.clear();
        }
    }

    impl<const N: usize> Deref for String<N> {
        type Target = str;

        fn deref(&self) -> &Self::Target {
            self.as_str()
        }
    }

    impl<const N: usize> AsRef<str> for String<N> {
        fn as_ref(&self) -> &str {
            self.as_str()
        }
    }

    impl<const N: usize> TryFrom<&str> for String<N> {
        type Error = CapacityError;

        fn try_from(value: &str) -> Result<Self, Self::Error> {
            let mut string = Self::new();
            string.push_str(value)?;
            Ok(string)
        }
    }

    impl<const N: usize> PartialEq for String<N> {
        fn eq(&self, other: &Self) -> bool {
            self.as_str() == other.as_str()
        }
    }

    impl<const N: usize> Eq for String<N> {}

    impl<const N: usize> PartialEq<str> for String<N> {
        fn eq(&self, other: &str) -> bool {
            self.as_str() == other
        }
    }

    impl<const N: usize> PartialEq<&str> for String<N> {
        fn eq(&self, other: &&str) -> bool {
            self.as_str() == *other
        }
    }
}

#[cfg(feature = "alloc")]
pub use alloc_backend::{CapacityError, Deque, String, Vec};

/// The byte queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteQueueError;

/// A bounded FIFO of bytes with contiguous access to the queued prefix.
///
/// The queue never allocates: its storage is the inline `[u8; N]` array. It is
/// used for bounded protocol output buffers such as AT-command lines.
pub struct ByteQueue<const N: usize> {
    data: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> ByteQueue<N> {
    /// Creates an empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            head: 0,
            len: 0,
        }
    }

    /// Returns the number of queued bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the queue is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes every queued byte.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Returns the queued bytes that are contiguous from the head.
    ///
    /// This may be shorter than [`Self::len`] after the queue has wrapped. Call
    /// [`Self::remove_prefix`] with the consumed length and call this again.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        let end = self.head + self.len;
        if end <= N {
            &self.data[self.head..end]
        } else {
            &self.data[self.head..N]
        }
    }

    /// Appends one byte, or returns [`ByteQueueError`] when the queue is full.
    pub fn push(&mut self, byte: u8) -> Result<(), ByteQueueError> {
        if self.len == N {
            return Err(ByteQueueError);
        }
        let index = (self.head + self.len) % N;
        self.data[index] = byte;
        self.len += 1;
        Ok(())
    }

    /// Appends a slice atomically, or returns [`ByteQueueError`] when it does
    /// not fit.
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), ByteQueueError> {
        if bytes.len() > N - self.len {
            return Err(ByteQueueError);
        }
        for &byte in bytes {
            self.push(byte)?;
        }
        Ok(())
    }

    /// Removes up to `count` bytes from the front.
    pub fn remove_prefix(&mut self, count: usize) {
        let count = count.min(self.len);
        self.head = (self.head + count) % N;
        self.len -= count;
        if self.len == 0 {
            self.head = 0;
        }
    }
}

impl<const N: usize> Default for ByteQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod byte_queue_tests {
    use super::ByteQueue;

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

    #[test]
    fn push_slice_is_atomic() {
        let mut queue = ByteQueue::<4>::new();
        queue.push_slice(&[1, 2]).unwrap();
        assert!(queue.push_slice(&[3, 4, 5]).is_err());
        assert_eq!(queue.as_slice(), &[1, 2]);
    }
}

#[cfg(all(test, feature = "alloc"))]
mod alloc_tests {
    use super::{Deque, String, Vec};

    #[test]
    fn vec_enforces_the_capacity_bound() {
        let mut vec = Vec::<u8, 3>::new();
        assert!(vec.is_empty());
        assert_eq!(vec.capacity(), 3);
        for value in 0..3 {
            vec.push(value).unwrap();
        }
        assert!(vec.is_full());
        assert_eq!(vec.push(9), Err(9));
        assert_eq!(vec.len(), 3);
        assert_eq!(&*vec, &[0, 1, 2]);

        assert!(vec.extend_from_slice(&[9]).is_err());
        assert!(vec.resize(4, 0).is_err());
        assert_eq!(vec.len(), 3);

        vec.truncate(1);
        assert_eq!(&*vec, &[0]);
        vec.extend_from_slice(&[4, 5]).unwrap();
        assert_eq!(&*vec, &[0, 4, 5]);
    }

    #[test]
    fn vec_operations_match_a_slice() {
        let mut vec = Vec::<u8, 4>::from_slice(&[3, 1, 2]).unwrap();
        assert_eq!(vec.len(), 3);
        assert_eq!(vec.pop(), Some(2));
        vec.insert(0, 9).unwrap();
        assert_eq!(&*vec, &[9, 3, 1]);
        assert_eq!(vec.swap_remove(1), 3);
        assert_eq!(&*vec, &[9, 1]);
        vec.retain(|value| *value == 1);
        assert_eq!(&*vec, &[1]);
    }

    #[test]
    fn deque_enforces_the_capacity_bound() {
        let mut deque = Deque::<u8, 2>::new();
        assert!(deque.is_empty());
        deque.push_back(1).unwrap();
        deque.push_front(0).unwrap();
        assert!(deque.is_full());
        assert_eq!(deque.push_back(2), Err(2));
        assert_eq!(deque.push_front(2), Err(2));
        assert_eq!(deque.pop_front(), Some(0));
        assert_eq!(deque.pop_back(), Some(1));
        assert!(deque.is_empty());

        deque.push_back(3).unwrap();
        deque.push_back(4).unwrap();
        assert_eq!(deque.get(1), Some(&4));
        assert_eq!(deque.swap_remove_back(0), Some(3));
        assert_eq!(deque.len(), 1);
    }

    #[test]
    fn string_enforces_the_byte_bound() {
        let mut string = String::<4>::new();
        assert!(string.is_empty());
        string.push_str("abc").unwrap();
        assert_eq!(string.as_str(), "abc");
        assert_eq!(string.len(), 3);
        assert!(string.push('d').is_ok());
        assert!(string.push('e').is_err());
        assert!(string.push_str("x").is_err());
        string.truncate(2);
        assert_eq!(string.as_str(), "ab");
        assert_eq!(String::<2>::try_from("abc"), Err(super::CapacityError));
    }
}
