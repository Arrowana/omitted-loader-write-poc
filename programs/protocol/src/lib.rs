#![no_std]

use pinocchio::{
    account::AccountView,
    cpi::{Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint, Address, ProgramResult,
};
use pinocchio_system::instructions::Transfer;
use protocol_interface::{
    CONFIG_AUTHORITY_LEN, CONFIG_AUTHORITY_OFFSET, CONFIG_DISCRIMINATOR, PROTOCOL_FEE_BUMP,
    PROTOCOL_FEE_SEED, TRUSTED_PROGRAM_ID_BYTES,
};

program_entrypoint!(process_instruction, 3);
no_allocator!();
nostd_panic_handler!();

static TRUSTED_PROGRAM_ID: Address = Address::new_from_array(TRUSTED_PROGRAM_ID_BYTES);

trait Owner {
    fn owner() -> &'static Address;
}

struct TrustedProgram;

impl Owner for TrustedProgram {
    #[inline(never)]
    fn owner() -> &'static Address {
        &TRUSTED_PROGRAM_ID
    }
}

#[inline(never)]
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    _instruction_data: &[u8],
) -> ProgramResult {
    let [authority, config, protocol_fee, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if config.owner() != TrustedProgram::owner() {
        return Err(ProgramError::IllegalOwner);
    }
    let data = config.try_borrow()?;
    let Some((discriminator, rest)) = data.split_at_checked(4) else {
        return Err(ProgramError::InvalidAccountData);
    };
    if discriminator != CONFIG_DISCRIMINATOR.to_le_bytes() {
        return Err(ProgramError::InvalidAccountData);
    }
    let Some((_, authority_data)) = rest.split_at_checked(CONFIG_AUTHORITY_OFFSET - 4) else {
        return Err(ProgramError::InvalidAccountData);
    };
    let Some((config_authority, _)) = authority_data.split_at_checked(CONFIG_AUTHORITY_LEN) else {
        return Err(ProgramError::InvalidAccountData);
    };
    if config_authority != authority.address().as_ref() {
        return Err(ProgramError::InvalidAccountData);
    }
    let protocol_fee_seed = PROTOCOL_FEE_SEED;
    let bump = [PROTOCOL_FEE_BUMP];
    let seeds = [Seed::from(&protocol_fee_seed), Seed::from(&bump)];
    let signer = Signer::from(&seeds);

    Transfer {
        from: protocol_fee,
        to: authority,
        lamports: protocol_fee.lamports(),
    }
    .invoke_signed(&[signer])
}
