use {
    litesvm::LiteSVM,
    protocol_interface::{
        CONFIG_AUTHORITY_LEN, CONFIG_AUTHORITY_OFFSET, CONFIG_DISCRIMINATOR, PROTOCOL_FEE_BUMP,
        PROTOCOL_FEE_PDA_BYTES, PROTOCOL_FEE_SEED, PROTOCOL_PROGRAM_ID_BYTES,
        TRUSTED_PROGRAM_ID_BYTES,
    },
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{account_meta::AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_loader_v3_interface::instruction as loader_v3_instruction,
    solana_message::Message,
    solana_packet::PACKET_DATA_SIZE,
    solana_sdk_ids::system_program,
    solana_signature::Signature,
    solana_signer::Signer as _,
    solana_system_interface::instruction as system_instruction,
    solana_transaction::Transaction,
    std::{ops::Range, path::PathBuf},
};

const PROTOCOL_FEE_LAMPORTS: u64 = 10_000_000;
const NONCE_ACCOUNT_LAMPORTS: u64 = 10_000_000;
const RODATA_RANGE: Range<usize> = 0x4e18..0x50a0;
const READ_ONLY_DATA_LOAD_RANGE: Range<usize> = 0x4e18..0x5358;
const TRUSTED_PROGRAM_ID_OFFSET: usize = 0x5035;
const PROTOCOL_FEE_PDA: Address = Address::new_from_array(PROTOCOL_FEE_PDA_BYTES);

#[test]
fn loader_write_chunk_size_matches_current_message_shape() {
    assert_eq!(loader_write_chunk_size(), 1012);
}

#[test]
fn trusted_program_id_is_materialized_in_rodata() {
    let program = read_program_elf();
    let hits = find_all(&program, &TRUSTED_PROGRAM_ID_BYTES);

    assert_eq!(hits, vec![TRUSTED_PROGRAM_ID_OFFSET]);
    assert!(
        RODATA_RANGE.contains(&hits[0]),
        "trusted program id should live in the current .rodata section"
    );
}

#[test]
fn const_derived_protocol_fee_pda_matches_runtime_derivation() {
    let (pda, bump) = Address::find_program_address(&[&PROTOCOL_FEE_SEED], &program_id());

    assert_eq!(pda, PROTOCOL_FEE_PDA);
    assert_eq!(bump, PROTOCOL_FEE_BUMP);
}

#[test]
fn unoptimized_program_still_loads() {
    let program = read_program_elf();
    try_configured_svm(&program).expect("LiteSVM should load the unoptimized ELF");
}

#[test]
fn clean_program_rejects_system_config() {
    let program = read_program_elf();
    let mut svm = configured_svm(&program);
    let fixture = install_withdrawal_accounts(&mut svm);

    send_withdrawal(&mut svm, &fixture).expect_err("clean program should reject system owner");
    assert_eq!(
        svm.get_account(&PROTOCOL_FEE_PDA).unwrap().lamports,
        PROTOCOL_FEE_LAMPORTS
    );
}

#[test]
fn omitted_trusted_owner_loader_write_allows_protocol_fee_withdrawal() {
    let mut program = read_program_elf();
    let censored_write = loader_write_range_containing(TRUSTED_PROGRAM_ID_OFFSET, program.len());

    assert_eq!(censored_write.len(), loader_write_chunk_size());
    assert!(
        READ_ONLY_DATA_LOAD_RANGE.contains(&censored_write.start)
            && READ_ONLY_DATA_LOAD_RANGE.contains(&(censored_write.end - 1)),
        "censored write should stay out of .text and ELF metadata"
    );
    assert!(
        find_all(&program[censored_write.clone()], &PROTOCOL_FEE_SEED).is_empty(),
        "censored write should not zero the protocol fee PDA signer seed"
    );

    program[censored_write].fill(0);

    let mut svm = configured_svm(&program);
    let fixture = install_withdrawal_accounts(&mut svm);
    let authority_balance_before = svm
        .get_account(&fixture.authority.pubkey())
        .unwrap()
        .lamports;

    send_withdrawal(&mut svm, &fixture).expect("omitted trusted owner write accepts system config");

    assert_eq!(
        svm.get_account(&PROTOCOL_FEE_PDA)
            .map(|account| account.lamports)
            .unwrap_or(0),
        0
    );
    assert_eq!(
        svm.get_account(&fixture.authority.pubkey())
            .unwrap()
            .lamports,
        authority_balance_before + PROTOCOL_FEE_LAMPORTS
    );
}

fn find_all(program: &[u8], needle: &[u8]) -> Vec<usize> {
    program
        .windows(needle.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == needle).then_some(offset))
        .collect()
}

struct WithdrawalFixture {
    payer: Keypair,
    authority: Keypair,
    config: Address,
}

fn install_withdrawal_accounts(svm: &mut LiteSVM) -> WithdrawalFixture {
    let payer = Keypair::new();
    let authority = Keypair::new();

    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&authority.pubkey(), 1_000_000_000).unwrap();
    let config = create_initialized_nonce_account(svm, &payer, &authority.pubkey()).pubkey();
    assert_nonce_config_layout(svm, &config, &authority.pubkey());

    svm.airdrop(&PROTOCOL_FEE_PDA, PROTOCOL_FEE_LAMPORTS)
        .unwrap();

    WithdrawalFixture {
        payer,
        authority,
        config,
    }
}

fn create_initialized_nonce_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    authority: &Address,
) -> Keypair {
    let nonce_account = Keypair::new();
    let instructions = system_instruction::create_nonce_account(
        &payer.pubkey(),
        &nonce_account.pubkey(),
        authority,
        NONCE_ACCOUNT_LAMPORTS,
    );
    send_setup_transaction(svm, instructions, &[payer, &nonce_account]);
    nonce_account
}

fn assert_nonce_config_layout(svm: &LiteSVM, nonce_account: &Address, authority: &Address) {
    let account = svm.get_account(nonce_account).unwrap();
    assert_eq!(&account.data[..4], &CONFIG_DISCRIMINATOR.to_le_bytes());
    assert_eq!(&account.data[4..8], &1u32.to_le_bytes());
    assert_eq!(
        &account.data[CONFIG_AUTHORITY_OFFSET..CONFIG_AUTHORITY_OFFSET + CONFIG_AUTHORITY_LEN],
        authority.as_ref()
    );
}

fn send_setup_transaction(svm: &mut LiteSVM, instructions: Vec<Instruction>, signers: &[&Keypair]) {
    let blockhash = svm.latest_blockhash();
    let payer = signers[0].pubkey();
    let tx = Transaction::new(
        signers,
        Message::new_with_blockhash(&instructions, Some(&payer), &blockhash),
        blockhash,
    );
    svm.send_transaction(tx).unwrap();
}

fn send_withdrawal(svm: &mut LiteSVM, fixture: &WithdrawalFixture) -> Result<(), String> {
    let instruction = Instruction {
        program_id: program_id(),
        accounts: vec![
            AccountMeta::new(fixture.authority.pubkey(), true),
            AccountMeta::new_readonly(fixture.config, false),
            AccountMeta::new(PROTOCOL_FEE_PDA, false),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data: Vec::new(),
    };
    let blockhash = svm.latest_blockhash();
    let tx = Transaction::new(
        &[&fixture.payer, &fixture.authority],
        Message::new_with_blockhash(&[instruction], Some(&fixture.payer.pubkey()), &blockhash),
        blockhash,
    );

    svm.send_transaction(tx)
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

fn configured_svm(program_elf: &[u8]) -> LiteSVM {
    try_configured_svm(program_elf).expect("LiteSVM should load the ELF")
}

fn loader_write_chunk_size() -> usize {
    calculate_max_chunk_size(loader_write_message(0, Vec::new()))
}

fn loader_write_range_containing(offset: usize, program_len: usize) -> Range<usize> {
    let chunk_size = loader_write_chunk_size();
    let start = (offset / chunk_size) * chunk_size;
    let end = start.saturating_add(chunk_size).min(program_len);

    start..end
}

fn loader_write_message(offset: u32, bytes: Vec<u8>) -> Message {
    let buffer = Address::new_from_array([8; 32]);
    let authority = Address::new_from_array([9; 32]);
    let instruction = loader_v3_instruction::write(&buffer, &authority, offset, bytes);
    Message::new_with_blockhash(
        &[instruction],
        Some(&authority),
        &Hash::new_from_array([1; 32]),
    )
}

fn calculate_max_chunk_size(baseline_msg: Message) -> usize {
    let tx_size = bincode::serialized_size(&Transaction {
        signatures: vec![
            Signature::default();
            baseline_msg.header.num_required_signatures as usize
        ],
        message: baseline_msg,
    })
    .unwrap() as usize;

    PACKET_DATA_SIZE.saturating_sub(tx_size).saturating_sub(1)
}

fn read_program_elf() -> Vec<u8> {
    let mut path = workspace_root();
    path.push("target/deploy/protocol.so");

    std::fs::read(&path).unwrap_or_else(|error| {
        panic!("failed to read {path:?}: {error}; run `cargo build-sbf -- -p protocol` first")
    })
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("protocol crate should live under programs/protocol")
        .to_path_buf()
}

fn try_configured_svm(program_elf: &[u8]) -> Result<LiteSVM, String> {
    let mut svm = LiteSVM::new();
    svm.add_program(program_id(), program_elf)
        .map_err(|error| format!("{error:?}"))?;
    Ok(svm)
}

fn program_id() -> Address {
    Address::new_from_array(PROTOCOL_PROGRAM_ID_BYTES)
}
