#![no_std]

pub const CONFIG_DISCRIMINATOR: u32 = 1;
pub const CONFIG_DISCRIMINATOR_BYTES: [u8; 4] = CONFIG_DISCRIMINATOR.to_le_bytes();
pub const CONFIG_AUTHORITY_OFFSET: usize = 8;
pub const CONFIG_AUTHORITY_LEN: usize = 32;
pub const CONFIG_AUTHORITY_END: usize = CONFIG_AUTHORITY_OFFSET + CONFIG_AUTHORITY_LEN;
pub const CONFIG_ACCOUNT_LEN: usize = 80;

pub const PROTOCOL_PROGRAM_ID_BYTES: [u8; 32] = [7; 32];
pub const PROTOCOL_FEE_SEED: [u8; 12] = *b"protocol_fee";

pub const PROTOCOL_FEE_DERIVATION: ([u8; 32], u8) =
    const_crypto::ed25519::derive_program_address(&[b"protocol_fee"], &PROTOCOL_PROGRAM_ID_BYTES);
pub const PROTOCOL_FEE_PDA_BYTES: [u8; 32] = PROTOCOL_FEE_DERIVATION.0;
pub const PROTOCOL_FEE_BUMP: u8 = PROTOCOL_FEE_DERIVATION.1;
const _: () = assert!(PROTOCOL_FEE_BUMP == 255);

pub const TRUSTED_PROGRAM_ID_BYTES: [u8; 32] = [
    0x13, 0xa7, 0x4c, 0x91, 0x22, 0xf0, 0x6d, 0x38, 0xbe, 0x05, 0x7a, 0xd3, 0x44, 0x8f, 0xc1, 0x2e,
    0x9b, 0x60, 0x17, 0xe4, 0x35, 0xac, 0x02, 0x79, 0xd8, 0x4b, 0xf6, 0x20, 0x8d, 0x31, 0xc9, 0x5e,
];
