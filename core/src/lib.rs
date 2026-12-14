#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    MlDsa44,
}

impl Algorithm {
    pub const fn id(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::MlDsa44 => -48,
        }
    }
}

pub trait Entropy {
    /// A false result invalidates the entire output.
    fn fill(&mut self, bytes: &mut [u8]) -> bool;
}

pub mod crypto;
pub mod ctap;
pub mod device;
pub mod entropy;
pub mod hid;
pub mod pad;
pub mod vault;
pub mod volume;
