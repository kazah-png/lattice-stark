//! Constant-time primitives.
//!
//! All functions here are branch-free and index-free with respect to their secret
//! inputs: decisions are encoded as all-zero / all-one masks derived arithmetically
//! (`0u64.wrapping_sub(bit)`), and data is combined with `&`, `|`, `^`.
//! [`core::hint::black_box`] is used as an optimisation barrier so that LLVM cannot
//! re-materialise a boolean and turn a masked select back into a conditional jump.

use core::hint::black_box;
use core::ops::{BitAnd, BitOr, BitXor, Deref, DerefMut, Not};
use core::sync::atomic::{compiler_fence, Ordering};

/// A secret boolean represented as the byte `0` or `1`.
///
/// `Choice` deliberately does not implement `PartialEq` or conversions to `bool`
/// that could be used in an `if`; use [`Choice::unwrap_u8`] only on public data or at
/// API boundaries where the result is revealed anyway.
#[derive(Clone, Copy, Debug)]
pub struct Choice(u8);

impl Choice {
    /// The constant `false`.
    pub const FALSE: Choice = Choice(0);
    /// The constant `true`.
    pub const TRUE: Choice = Choice(1);

    /// Build a `Choice` from the least-significant bit of `b`.
    #[inline]
    pub fn from_u8(b: u8) -> Self {
        Choice(black_box(b & 1))
    }

    /// Reveal the underlying bit (`0` or `1`).
    #[inline]
    pub fn unwrap_u8(self) -> u8 {
        self.0
    }

    /// `0x00` if false, `0xFF` if true.
    #[inline]
    pub fn mask_u8(self) -> u8 {
        0u8.wrapping_sub(black_box(self.0))
    }

    /// `0x0000` if false, `0xFFFF` if true.
    #[inline]
    pub fn mask_u16(self) -> u16 {
        0u16.wrapping_sub(black_box(self.0) as u16)
    }

    /// All-zero / all-one 32-bit mask.
    #[inline]
    pub fn mask_u32(self) -> u32 {
        0u32.wrapping_sub(black_box(self.0) as u32)
    }

    /// All-zero / all-one 64-bit mask.
    #[inline]
    pub fn mask_u64(self) -> u64 {
        0u64.wrapping_sub(black_box(self.0) as u64)
    }
}

impl BitAnd for Choice {
    type Output = Choice;
    #[inline]
    fn bitand(self, rhs: Choice) -> Choice {
        Choice(self.0 & rhs.0)
    }
}

impl BitOr for Choice {
    type Output = Choice;
    #[inline]
    fn bitor(self, rhs: Choice) -> Choice {
        Choice(self.0 | rhs.0)
    }
}

impl BitXor for Choice {
    type Output = Choice;
    #[inline]
    fn bitxor(self, rhs: Choice) -> Choice {
        Choice(self.0 ^ rhs.0)
    }
}

impl Not for Choice {
    type Output = Choice;
    #[inline]
    fn not(self) -> Choice {
        Choice(self.0 ^ 1)
    }
}

/// `1` iff `x == 0`.
#[inline]
pub fn ct_is_zero_u64(x: u64) -> Choice {
    let x = black_box(x);
    // (x | -x) has its top bit set iff x != 0.
    let nonzero = ((x | x.wrapping_neg()) >> 63) as u8;
    Choice(nonzero ^ 1)
}

/// `1` iff `a == b`.
#[inline]
pub fn ct_eq_u64(a: u64, b: u64) -> Choice {
    ct_is_zero_u64(a ^ b)
}

/// `1` iff `a == b`.
#[inline]
pub fn ct_eq_u32(a: u32, b: u32) -> Choice {
    ct_is_zero_u64((a ^ b) as u64)
}

/// `1` iff `a < b` (unsigned), computed from the borrow bit of `a - b`.
#[inline]
pub fn ct_lt_u64(a: u64, b: u64) -> Choice {
    let (a, b) = (black_box(a), black_box(b));
    let borrow = ((!a & b) | (!(a ^ b) & a.wrapping_sub(b))) >> 63;
    Choice(borrow as u8)
}

/// `1` iff `a < b` (unsigned).
#[inline]
pub fn ct_lt_u32(a: u32, b: u32) -> Choice {
    // Both operands fit in 33 bits of an u64, so the subtraction borrow is the sign bit.
    let d = (a as u64).wrapping_sub(b as u64);
    Choice((d >> 63) as u8)
}

/// Byte-slice equality in time depending only on the (public) lengths.
pub fn ct_eq(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        // Lengths are public.
        return Choice::FALSE;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    ct_is_zero_u64(black_box(acc) as u64)
}

/// Returns `a` if `c == 0` and `b` if `c == 1`.
#[inline]
pub fn ct_select_u8(a: u8, b: u8, c: Choice) -> u8 {
    a ^ (c.mask_u8() & (a ^ b))
}

/// Returns `a` if `c == 0` and `b` if `c == 1`.
#[inline]
pub fn ct_select_u32(a: u32, b: u32, c: Choice) -> u32 {
    a ^ (c.mask_u32() & (a ^ b))
}

/// Returns `a` if `c == 0` and `b` if `c == 1`.
#[inline]
pub fn ct_select_u64(a: u64, b: u64, c: Choice) -> u64 {
    a ^ (c.mask_u64() & (a ^ b))
}

/// Returns `a` if `c == 0` and `b` if `c == 1`.
#[inline]
pub fn ct_select_i16(a: i16, b: i16, c: Choice) -> i16 {
    a ^ ((c.mask_u16() as i16) & (a ^ b))
}

/// Returns `a` if `c == 0` and `b` if `c == 1`.
#[inline]
pub fn ct_select_i32(a: i32, b: i32, c: Choice) -> i32 {
    a ^ ((c.mask_u32() as i32) & (a ^ b))
}

/// Overwrite `dst` with `src` iff `c == 1` (both slices must have equal length).
pub fn conditional_assign(dst: &mut [u8], src: &[u8], c: Choice) {
    assert_eq!(dst.len(), src.len(), "conditional_assign: length mismatch");
    let m = c.mask_u8();
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= m & (*d ^ *s);
    }
}

/// Swap the contents of `a` and `b` iff `c == 1`.
pub fn conditional_swap<T>(a: &mut [T], b: &mut [T], c: Choice)
where
    T: Copy + BitXor<Output = T> + BitAnd<Output = T> + core::ops::BitXorAssign + FromMask,
{
    assert_eq!(a.len(), b.len(), "conditional_swap: length mismatch");
    let m = T::from_mask(c);
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        let t = m & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

/// Integer types that can be built from a [`Choice`] as an all-zero / all-one mask.
pub trait FromMask {
    /// Expand `c` into an all-zero or all-one value.
    fn from_mask(c: Choice) -> Self;
}

impl FromMask for u8 {
    fn from_mask(c: Choice) -> Self {
        c.mask_u8()
    }
}
impl FromMask for u32 {
    fn from_mask(c: Choice) -> Self {
        c.mask_u32()
    }
}
impl FromMask for u64 {
    fn from_mask(c: Choice) -> Self {
        c.mask_u64()
    }
}

/// Securely overwrite a value with zeros in a way the optimiser cannot elide.
pub trait Zeroize {
    /// Wipe `self`.
    fn zeroize(&mut self);
}

impl<T: Copy + Default> Zeroize for [T] {
    fn zeroize(&mut self) {
        for x in self.iter_mut() {
            // SAFETY: `x` is a valid, aligned, exclusive reference to a `Copy` value,
            // so a volatile write of a plain value is sound.
            #[allow(unsafe_code)]
            unsafe {
                core::ptr::write_volatile(x, T::default());
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl<T: Copy + Default, const N: usize> Zeroize for [T; N] {
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize()
    }
}

impl Zeroize for u64 {
    fn zeroize(&mut self) {
        core::slice::from_mut(self).zeroize()
    }
}

/// Owning wrapper that wipes its contents when dropped.
pub struct Zeroizing<T: Zeroize>(T);

impl<T: Zeroize> Zeroizing<T> {
    /// Wrap a secret value.
    pub fn new(v: T) -> Self {
        Zeroizing(v)
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons() {
        for &(a, b) in &[(0u64, 0u64), (1, 0), (0, 1), (u64::MAX, 0), (0, u64::MAX), (5, 5), (u64::MAX, u64::MAX)] {
            assert_eq!(ct_eq_u64(a, b).unwrap_u8() == 1, a == b);
            assert_eq!(ct_lt_u64(a, b).unwrap_u8() == 1, a < b);
        }
        for &(a, b) in &[(0u32, 0u32), (1, 0), (0, 1), (u32::MAX, 0), (0, u32::MAX)] {
            assert_eq!(ct_lt_u32(a, b).unwrap_u8() == 1, a < b);
        }
    }

    #[test]
    fn select_and_swap() {
        assert_eq!(ct_select_u8(3, 9, Choice::FALSE), 3);
        assert_eq!(ct_select_u8(3, 9, Choice::TRUE), 9);
        assert_eq!(ct_select_i16(-3, 9, Choice::TRUE), 9);
        assert_eq!(ct_select_i32(-3, 9, Choice::FALSE), -3);
        let mut a = [1u8, 2, 3];
        let mut b = [4u8, 5, 6];
        conditional_swap(&mut a, &mut b, Choice::FALSE);
        assert_eq!((a, b), ([1, 2, 3], [4, 5, 6]));
        conditional_swap(&mut a, &mut b, Choice::TRUE);
        assert_eq!((a, b), ([4, 5, 6], [1, 2, 3]));
        conditional_assign(&mut a, &[9, 9, 9], Choice::TRUE);
        assert_eq!(a, [9, 9, 9]);
    }

    #[test]
    fn zeroize_wipes() {
        let mut s = [0xAAu8; 64];
        s.zeroize();
        assert!(s.iter().all(|&x| x == 0));
        let z = Zeroizing::new([7u32; 4]);
        assert_eq!(z[0], 7);
    }
}
