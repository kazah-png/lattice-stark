//! Constant-time building blocks: masked selection, comparison, swapping and
//! guaranteed memory wiping.

pub mod subtle;

pub use subtle::{
    conditional_assign, conditional_swap, ct_eq, ct_eq_u32, ct_eq_u64, ct_is_zero_u64, ct_lt_u32, ct_lt_u64,
    ct_select_i16, ct_select_i32, ct_select_u32, ct_select_u64, ct_select_u8, Choice, Zeroize, Zeroizing,
};
