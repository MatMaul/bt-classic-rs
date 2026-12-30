//! Bounded collections with a selectable backing store.
//!
//! The stack uses these types instead of depending on a particular collection
//! crate directly. Every build exposes the same `Vec`, `Deque`, `String`, and
//! `CapacityError` types with one documented API; only their storage backend
//! changes with the `alloc` feature.
//!
//! Without `alloc` the storage is inline and backed by `heapless` containers,
//! so capacity `N` is resident for the whole lifetime of the value. With
//! `alloc` the storage lives on the heap and is allocated lazily as the
//! collection grows, so an idle stack no longer carries every buffer inline.
//!
//! In both builds the logical length is bounded by `N` and the fallible API
//! is identical: `push` refuses to grow past `N`, `resize` fails past `N`, and
//! an allocation failure is reported through the same error value. Protocol
//! behaviour, queue overflow handling, and failure modes are therefore the
//! same in both builds. Heap-backed collections may reserve more heap capacity
//! than their logical bound `N` as they grow.
//!
//! Enabling `alloc` requires a global allocator in the final binary, exactly
//! like any other `alloc` user. The library crates stay `no_std`.

// Keep the dependency visible to Cargo's unused-dependency lint in every
// feature configuration; with `alloc` the inline backend is compiled out.
#[allow(unused_imports)]
use heapless as _;

use core::fmt;
use core::ops::{Deref, DerefMut};
use core::str::FromStr;

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;
#[cfg(feature = "alloc")]
use alloc::string::String as AllocString;
#[cfg(feature = "alloc")]
use alloc::vec::Vec as AllocVec;

/// The collection could not grow: either `N` was reached or the allocator
/// refused the reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("capacity exceeded")]
pub struct CapacityError;

// ---- Vec ----

/// A growable vector bounded by `N` elements.
///
/// With `alloc` disabled the elements live inline in the value; with `alloc`
/// enabled they live on the heap. The bound is enforced by this type on every
/// operation that can grow the vector.
#[derive(Clone)]
pub struct Vec<T, const N: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: heapless::Vec<T, N>,
    #[cfg(feature = "alloc")]
    inner: AllocVec<T>,
}

impl<T: fmt::Debug, const N: usize> fmt::Debug for Vec<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

impl<T, const N: usize> Vec<T, N> {
    /// Creates an empty vector. Does not allocate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: {
                #[cfg(not(feature = "alloc"))]
                {
                    heapless::Vec::new()
                }
                #[cfg(feature = "alloc")]
                {
                    AllocVec::new()
                }
            },
        }
    }

    /// Copies a slice into a new vector.
    pub fn from_slice(other: &[T]) -> Result<Self, CapacityError>
    where
        T: Clone,
    {
        #[cfg(not(feature = "alloc"))]
        {
            heapless::Vec::from_slice(other)
                .map(|inner| Self { inner })
                .map_err(|_| CapacityError)
        }
        #[cfg(feature = "alloc")]
        {
            if other.len() > N {
                return Err(CapacityError);
            }
            let mut inner = AllocVec::new();
            inner.try_reserve(other.len()).map_err(|_| CapacityError)?;
            inner.extend_from_slice(other);
            Ok(Self { inner })
        }
    }

    /// The capacity bound `N`.
    ///
    /// This is the maximum length the vector may reach.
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
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.push(item)
        }
        #[cfg(feature = "alloc")]
        {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push(item);
            Ok(())
        }
    }

    /// Removes and returns the last element.
    pub fn pop(&mut self) -> Option<T> {
        self.inner.pop()
    }

    /// Inserts an element at `index`, or returns it when the vector is full.
    ///
    /// Panics when `index > len`.
    pub fn insert(&mut self, index: usize, element: T) -> Result<(), T> {
        let len = self.len();
        assert!(
            index <= len,
            "insertion index (is {index}) should be <= len (is {len})"
        );
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.insert(index, element)
        }
        #[cfg(feature = "alloc")]
        {
            if self.inner.len() >= N {
                return Err(element);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(element);
            }
            self.inner.insert(index, element);
            Ok(())
        }
    }

    /// Removes the element at `index`, shifting the rest left.
    ///
    /// Panics when `index >= len`.
    #[must_use]
    pub fn remove(&mut self, index: usize) -> T {
        self.inner.remove(index)
    }

    /// Removes the element at `index` by swapping it with the last one.
    ///
    /// Panics when `index >= len`.
    #[must_use]
    pub fn swap_remove(&mut self, index: usize) -> T {
        self.inner.swap_remove(index)
    }

    /// Appends a slice, or fails when it does not fit.
    pub fn extend_from_slice(&mut self, other: &[T]) -> Result<(), CapacityError>
    where
        T: Clone,
    {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner
                .extend_from_slice(other)
                .map_err(|_| CapacityError)
        }
        #[cfg(feature = "alloc")]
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
    }

    /// Resizes to `new_len`, filling with clones of `value`.
    pub fn resize(&mut self, new_len: usize, value: T) -> Result<(), CapacityError>
    where
        T: Clone,
    {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.resize(new_len, value).map_err(|_| CapacityError)
        }
        #[cfg(feature = "alloc")]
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
        self.as_slice().iter()
    }

    /// Iterates mutably over the elements.
    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, T> {
        self.as_mut_slice().iter_mut()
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

impl<T, const N: usize> Extend<T> for Vec<T, N> {
    /// Extends the vector from an iterator.
    ///
    /// Panics if the vector cannot hold all elements of the iterator.
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.push(item).ok().expect("Vec::extend overflow");
        }
    }
}

impl<'a, T: 'a + Copy, const N: usize> Extend<&'a T> for Vec<T, N> {
    fn extend<I: IntoIterator<Item = &'a T>>(&mut self, iter: I) {
        self.extend(iter.into_iter().copied());
    }
}

impl<T, const N: usize> FromIterator<T> for Vec<T, N> {
    /// Collects an iterator into a vector.
    ///
    /// Panics if the iterator yields more than `N` elements.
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
    #[cfg(not(feature = "alloc"))]
    type IntoIter = heapless::vec::IntoIter<T, N, usize>;
    #[cfg(feature = "alloc")]
    type IntoIter = alloc::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a Vec<T, N> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a mut Vec<T, N> {
    type Item = &'a mut T;
    type IntoIter = core::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_mut_slice().iter_mut()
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
#[derive(Clone)]
pub struct Deque<T, const N: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: heapless::Deque<T, N>,
    #[cfg(feature = "alloc")]
    inner: VecDeque<T>,
}

impl<T: fmt::Debug, const N: usize> fmt::Debug for Deque<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T, const N: usize> Deque<T, N> {
    /// Creates an empty deque. Does not allocate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: {
                #[cfg(not(feature = "alloc"))]
                {
                    heapless::Deque::new()
                }
                #[cfg(feature = "alloc")]
                {
                    VecDeque::new()
                }
            },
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
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.push_back(item)
        }
        #[cfg(feature = "alloc")]
        {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push_back(item);
            Ok(())
        }
    }

    /// Prepends an element, or returns it when the deque is full.
    pub fn push_front(&mut self, item: T) -> Result<(), T> {
        #[cfg(not(feature = "alloc"))]
        {
            self.inner.push_front(item)
        }
        #[cfg(feature = "alloc")]
        {
            if self.inner.len() >= N {
                return Err(item);
            }
            if self.inner.try_reserve(1).is_err() {
                return Err(item);
            }
            self.inner.push_front(item);
            Ok(())
        }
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

    /// The first element, same as [`Self::front`].
    pub fn first(&self) -> Option<&T> {
        self.front()
    }

    /// The last element, same as [`Self::back`].
    pub fn last(&self) -> Option<&T> {
        self.back()
    }

    /// The element at `index`.
    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index)
    }

    /// The element at `index`, mutably.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.inner.get_mut(index)
    }

    /// Returns the contents as two slices in front-to-back order.
    ///
    /// The first slice runs from the front to the end of storage; the second
    /// holds the wrapped remainder. Either may be empty.
    #[must_use]
    pub fn as_slices(&self) -> (&[T], &[T]) {
        self.inner.as_slices()
    }

    /// Returns the contents as two mutable slices in front-to-back order.
    #[must_use]
    pub fn as_mut_slices(&mut self) -> (&mut [T], &mut [T]) {
        self.inner.as_mut_slices()
    }

    /// Iterates from front to back.
    pub fn iter(&self) -> core::iter::Chain<core::slice::Iter<'_, T>, core::slice::Iter<'_, T>> {
        let (front, back) = self.as_slices();
        front.iter().chain(back.iter())
    }

    /// Iterates mutably from front to back.
    pub fn iter_mut(
        &mut self,
    ) -> core::iter::Chain<core::slice::IterMut<'_, T>, core::slice::IterMut<'_, T>> {
        let (front, back) = self.as_mut_slices();
        front.iter_mut().chain(back.iter_mut())
    }

    /// Swaps the elements at indices `i` and `j`.
    ///
    /// Panics if either index is out of bounds.
    pub fn swap(&mut self, i: usize, j: usize) {
        self.inner.swap(i, j);
    }

    /// Retains only the elements for which `f` returns `true`.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&T) -> bool,
    {
        let len = self.len();
        for _ in 0..len {
            let Some(item) = self.pop_front() else {
                break;
            };
            if f(&item) {
                let _ = self.push_back(item);
            }
        }
    }

    /// Shortens the deque to `len` elements from the front.
    pub fn truncate(&mut self, len: usize) {
        while self.len() > len {
            self.pop_back();
        }
    }

    /// Removes and returns the element at `index`, preserving order.
    ///
    /// Returns `None` when `index` is out of bounds.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        let len = self.len();
        if index >= len {
            return None;
        }
        for next in index..len - 1 {
            self.swap(next, next + 1);
        }
        self.pop_back()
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
    #[cfg(not(feature = "alloc"))]
    type IntoIter = heapless::deque::IntoIter<T, N>;
    #[cfg(feature = "alloc")]
    type IntoIter = alloc::collections::vec_deque::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a Deque<T, N> {
    type Item = &'a T;
    type IntoIter = core::iter::Chain<core::slice::Iter<'a, T>, core::slice::Iter<'a, T>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a mut Deque<T, N> {
    type Item = &'a mut T;
    type IntoIter = core::iter::Chain<core::slice::IterMut<'a, T>, core::slice::IterMut<'a, T>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

// ---- String ----

/// A UTF-8 string bounded by `N` bytes.
#[derive(Clone)]
pub struct String<const N: usize> {
    #[cfg(not(feature = "alloc"))]
    inner: heapless::String<N>,
    #[cfg(feature = "alloc")]
    inner: AllocString,
}

impl<const N: usize> fmt::Debug for String<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for String<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl<const N: usize> String<N> {
    /// Creates an empty string. Does not allocate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: {
                #[cfg(not(feature = "alloc"))]
                {
                    heapless::String::new()
                }
                #[cfg(feature = "alloc")]
                {
                    AllocString::new()
                }
            },
        }
    }

    /// The capacity bound `N` in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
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
        let new_len = self.len().checked_add(string.len()).ok_or(CapacityError)?;
        if new_len > N {
            return Err(CapacityError);
        }
        if string.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "alloc")]
        self.inner
            .try_reserve(string.len())
            .map_err(|_| CapacityError)?;
        #[cfg(not(feature = "alloc"))]
        self.inner.push_str(string).map_err(|_| CapacityError)?;
        #[cfg(feature = "alloc")]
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

    /// The contents as a mutable string slice.
    #[must_use]
    pub fn as_mut_str(&mut self) -> &mut str {
        self.inner.as_mut_str()
    }

    /// The contents as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// Shortens the string to `new_len` bytes.
    ///
    /// Has no effect when `new_len` exceeds the current length. Panics when
    /// `new_len` is not a character boundary.
    pub fn truncate(&mut self, new_len: usize) {
        self.inner.truncate(new_len);
    }

    /// Removes every byte.
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Removes the last character and returns it.
    pub fn pop(&mut self) -> Option<char> {
        self.inner.pop()
    }

    /// Removes the character at byte index `index` and returns it.
    ///
    /// Panics when `index` is out of bounds or not a character boundary.
    pub fn remove(&mut self, index: usize) -> char {
        self.inner.remove(index)
    }

    /// Inserts a character at byte index `idx`.
    ///
    /// Panics when `idx` is out of bounds or not a character boundary.
    pub fn insert(&mut self, idx: usize, ch: char) -> Result<(), CapacityError> {
        assert!(self.is_char_boundary(idx), "index must be a char boundary");
        let new_len = self.len().checked_add(ch.len_utf8()).ok_or(CapacityError)?;
        if new_len > N {
            return Err(CapacityError);
        }
        #[cfg(feature = "alloc")]
        self.inner
            .try_reserve(ch.len_utf8())
            .map_err(|_| CapacityError)?;
        #[cfg(not(feature = "alloc"))]
        self.inner.insert(idx, ch).map_err(|_| CapacityError)?;
        #[cfg(feature = "alloc")]
        self.inner.insert(idx, ch);
        Ok(())
    }

    /// Inserts a string slice at byte index `idx`.
    ///
    /// Panics when `idx` is out of bounds or not a character boundary.
    pub fn insert_str(&mut self, idx: usize, string: &str) -> Result<(), CapacityError> {
        assert!(self.is_char_boundary(idx), "index must be a char boundary");
        let new_len = self.len().checked_add(string.len()).ok_or(CapacityError)?;
        if new_len > N {
            return Err(CapacityError);
        }
        #[cfg(feature = "alloc")]
        self.inner
            .try_reserve(string.len())
            .map_err(|_| CapacityError)?;
        #[cfg(not(feature = "alloc"))]
        self.inner
            .insert_str(idx, string)
            .map_err(|_| CapacityError)?;
        #[cfg(feature = "alloc")]
        self.inner.insert_str(idx, string);
        Ok(())
    }
}

impl<const N: usize> Default for String<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for String<N> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl<const N: usize> DerefMut for String<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_str()
    }
}

impl<const N: usize> AsRef<str> for String<N> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<[u8]> for String<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> FromStr for String<N> {
    type Err = CapacityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut string = Self::new();
        string.push_str(value)?;
        Ok(string)
    }
}

impl<const N: usize> TryFrom<&str> for String<N> {
    type Error = CapacityError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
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

impl<const N: usize> PartialEq<String<N>> for str {
    fn eq(&self, other: &String<N>) -> bool {
        self == other.as_str()
    }
}

impl<const N: usize> PartialEq<String<N>> for &str {
    fn eq(&self, other: &String<N>) -> bool {
        *self == other.as_str()
    }
}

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
    ///
    /// Does nothing when the queue is empty or `count` is zero, so a
    /// zero-capacity queue (`N == 0`) is handled without panicking.
    pub fn remove_prefix(&mut self, count: usize) {
        let count = count.min(self.len);
        if count == 0 {
            return;
        }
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

    #[test]
    fn zero_capacity_queue_is_graceful() {
        let mut queue = ByteQueue::<0>::new();
        assert!(queue.is_empty());
        assert_eq!(queue.as_slice(), &[]);
        assert_eq!(queue.push(1), Err(super::ByteQueueError));
        assert!(queue.push_slice(&[]).is_ok());
        assert_eq!(queue.push_slice(&[1]), Err(super::ByteQueueError));
        queue.remove_prefix(0);
        queue.remove_prefix(1);
        queue.clear();
        assert!(queue.is_empty());
    }
}

#[cfg(test)]
mod collection_tests {
    use super::{CapacityError, Deque, String, Vec};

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

        vec.resize_default(3).unwrap();
        assert_eq!(&*vec, &[1, 0, 0]);
        vec.retain_mut(|value| {
            *value += 1;
            *value != 2
        });
        assert_eq!(&*vec, &[1, 1]);
    }

    #[test]
    fn vec_traits_and_iterators_agree() {
        let mut vec = Vec::<u8, 6>::new();
        vec.extend([1, 2, 3]);
        vec.extend_from_slice(&[4]).unwrap();
        assert_eq!(vec.iter().copied().collect::<Vec<u8, 6>>(), [1, 2, 3, 4]);
        for value in &mut vec {
            *value *= 2;
        }
        assert_eq!(&vec[..], &[2, 4, 6, 8]);
        assert_eq!(vec.clone().into_iter().sum::<u8>(), 20);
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
    fn deque_common_operations_preserve_order() {
        let mut deque = Deque::<u8, 6>::new();
        for value in 0..4 {
            deque.push_back(value).unwrap();
        }
        assert_eq!(deque.first(), Some(&0));
        assert_eq!(deque.last(), Some(&3));
        deque.swap(0, 3);
        assert_eq!(deque.iter().copied().collect::<Vec<u8, 6>>(), [3, 1, 2, 0]);
        deque.swap(0, 3);

        assert_eq!(deque.remove(1), Some(1));
        assert_eq!(deque.iter().copied().collect::<Vec<u8, 6>>(), [0, 2, 3]);
        assert_eq!(deque.remove(9), None);

        deque.retain(|value| *value != 2);
        assert_eq!(deque.iter().copied().collect::<Vec<u8, 6>>(), [0, 3]);
        deque.truncate(1);
        assert_eq!(deque.len(), 1);

        deque.push_back(4).unwrap();
        assert_eq!(deque.as_slices(), (&[0, 4][..], &[][..]));
        assert_eq!(deque.make_contiguous(), &mut [0, 4]);
    }

    #[test]
    fn string_enforces_the_byte_bound() {
        let mut string = String::<4>::new();
        assert!(string.is_empty());
        assert_eq!(string.capacity(), 4);
        string.push_str("abc").unwrap();
        assert_eq!(string.as_str(), "abc");
        assert_eq!(string.len(), 3);
        assert!(string.push('d').is_ok());
        assert!(string.push('e').is_err());
        assert!(string.push_str("x").is_err());
        string.truncate(2);
        assert_eq!(string.as_str(), "ab");
        assert_eq!(String::<2>::try_from("abc"), Err(CapacityError));
        assert_eq!("abc".parse::<String<2>>(), Err(CapacityError));
        assert_eq!("ab".parse::<String<2>>().unwrap().as_str(), "ab");
    }

    #[test]
    fn string_common_operations_match_str() {
        let mut string = String::<8>::new();
        string.push_str("bar").unwrap();
        string.insert(0, 'f').unwrap();
        assert_eq!(string.as_str(), "fbar");
        string.insert_str(1, "oo").unwrap();
        assert_eq!(string.as_str(), "foobar");
        assert!(string.insert_str(0, "too-long").is_err());
        assert_eq!(string.pop(), Some('r'));
        assert_eq!(string.remove(0), 'f');
        assert_eq!(string.as_str(), "ooba");
        string.as_mut_str().make_ascii_uppercase();
        assert_eq!(string.as_str(), "OOBA");
        assert_eq!(string, "OOBA");
        assert_eq!("OOBA", string);
        assert_eq!(string.as_bytes(), b"OOBA");
    }
}
