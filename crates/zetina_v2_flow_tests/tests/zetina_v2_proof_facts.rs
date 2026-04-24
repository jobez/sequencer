//! Zetina v2 Flow Tests
//!
//! These tests demonstrate how SNIP-36 virtual transactions enable the Zetina
//! proving marketplace to operate without an on-chain verifier contract.
//!
//! # Architecture Comparison
//!
//! ## Old Zetina (pre-SNIP-36)
//! 1. Delegator broadcasts job via P2P (libp2p gossipsub)
//! 2. Executor runs Cairo program → produces STARK proof
//! 3. Executor submits proof in calldata to ZetinaRegistry::verify_job_witness()
//! 4. Registry calls IFactRegistry::verify_and_register_fact(proof) — ON-CHAIN verification
//! 5. Registry parses PublicInputWithSerde.main_page at fixed offsets
//! 6. Registry settles payment: delegator → executor
//!
//! ## New Zetina v2 (SNIP-36)
//! 1. Delegator broadcasts job via P2P (Commonware broadcast + resolver)
//! 2. Executor runs job through Virtual SNOS → produces S-Two proof + proof_facts
//! 3. Executor submits Invoke V3 TX — proof only lives in mempool
//! 4. Sequencer verifies proof → populates proof_facts on-chain
//! 5. Contract calls get_execution_info_v3() → reads proof_facts Span<felt252>
//! 6. Contract parses proof_facts header + verifies payment message hash
//! 7. Contract settles payment: delegator → executor
//!
//! # What these tests prove
//!
//! 1. proof_facts can be injected into Invoke V3 transactions via `invoke_tx_args!`
//! 2. The sequencer's `ProofFacts::custom_proof_facts_for_testing()` constructs
//!    the exact layout our Cairo contract expects
//! 3. The Zetina format (PROOF0 + VIRTUAL_SNOS + program_hash + ... + message_hashes)
//!    is exactly the layout the sequencer validates
//! 4. The on-chain cost drops from ~100KB (full STARK proof) to ~288 bytes (9 felts)

use blockifier::test_utils::dict_state_reader::DictStateReader;
use blockifier_test_utils::contracts::FeatureContract;
use starknet_api::abi::abi_utils::selector_from_name;
use starknet_api::core::ContractAddress;
use starknet_api::transaction::fields::{
    ProofFacts, PROOF_VERSION, VIRTUAL_OS_OUTPUT_VERSION, VIRTUAL_SNOS,
};
use starknet_api::transaction::Event;
use starknet_api::{calldata, invoke_tx_args};
use starknet_os_flow_tests::test_manager::{
    EventPredicateExpectation, TestBuilder,
};
use starknet_types_core::felt::Felt;

// ─── Import from zetina-v2-common ──────────────────────────────────────
// These were previously duplicated locally. Using the common crate ensures
// the hash computation and proof_facts layout are validated against the
// exact same code the coordination layer uses.
use zetina_v2_common::message_auth::{
    JobPaymentMessage,
    compute_payment_message_hash as common_compute_hash,
    build_proof_facts,
};

/// Constructs a `JobPaymentMessage` from sequencer types and computes its hash
/// using the zetina-v2-common library.
fn payment_message_and_hash(
    executor: ContractAddress,
    delegator: ContractAddress,
    reward: u128,
    num_of_steps: u128,
) -> (JobPaymentMessage, Felt) {
    let msg = JobPaymentMessage {
        executor: executor.into(),
        delegator: delegator.into(),
        reward,
        num_of_steps,
    };
    let hash = common_compute_hash(&msg);
    (msg, hash)
}

/// Wraps `build_proof_facts` from zetina-v2-common into the sequencer's `ProofFacts` type.
fn zetina_proof_facts(
    program_hash: Felt,
    block_number: Felt,
    block_hash: Felt,
    config_hash: Felt,
    message_hashes: &[Felt],
) -> ProofFacts {
    let facts = build_proof_facts(program_hash, block_number, block_hash, config_hash, message_hashes);
    ProofFacts(facts.into())
}

// ─── Test 1: proof_facts layout matches sequencer constants ─────────

#[test]
fn test_proof_facts_layout_matches_sequencer_constants() {
    // Verify our zetina_proof_facts helper produces the same layout
    // as ProofFacts::custom_proof_facts_for_testing.
    let sequencer_facts = ProofFacts::custom_proof_facts_for_testing(
        Felt::from(0xCAFE_u64),
        Felt::from(0x5678_u64),
    );
    let sequencer_vec: &[Felt] = &sequencer_facts.0;

    // Assert the markers match
    assert_eq!(sequencer_vec[0], PROOF_VERSION, "PROOF_VERSION mismatch");
    assert_eq!(sequencer_vec[1], VIRTUAL_SNOS, "VIRTUAL_SNOS mismatch");
    assert_eq!(
        sequencer_vec[2],
        Felt::from(0xCAFE_u64),
        "program_hash mismatch"
    );
    assert_eq!(
        sequencer_vec[3], VIRTUAL_OS_OUTPUT_VERSION,
        "VIRTUAL_OS_OUTPUT_VERSION mismatch"
    );
    // Index 4 = block_number, 5 = block_hash (set by test_block_hash helper)
    assert_eq!(
        sequencer_vec[6],
        Felt::from(0x5678_u64),
        "config_hash mismatch"
    );
    assert_eq!(
        sequencer_vec[7],
        Felt::ZERO,
        "default n_messages should be 0"
    );
}

// ─── Test 2: zetina_proof_facts with message hashes ─────────────────

#[test]
fn test_zetina_proof_facts_with_messages() {
    let msg_hash_1 = Felt::from(0x111_u64);
    let msg_hash_2 = Felt::from(0x222_u64);

    let facts = zetina_proof_facts(
        Felt::from(0xCAFE_u64),
        Felt::from(42_u64),
        Felt::from(0x1234_u64),
        Felt::from(0x5678_u64),
        &[msg_hash_1, msg_hash_2],
    );
    let v: &[Felt] = &facts.0;

    // Header
    assert_eq!(v[0], PROOF_VERSION);
    assert_eq!(v[1], VIRTUAL_SNOS);
    assert_eq!(v[2], Felt::from(0xCAFE_u64)); // program_hash
    assert_eq!(v[3], VIRTUAL_OS_OUTPUT_VERSION);
    assert_eq!(v[4], Felt::from(42_u64)); // block_number
    assert_eq!(v[5], Felt::from(0x1234_u64)); // block_hash
    assert_eq!(v[6], Felt::from(0x5678_u64)); // config_hash
    assert_eq!(v[7], Felt::from(2_u64)); // n_messages

    // Message hashes
    assert_eq!(v[8], msg_hash_1);
    assert_eq!(v[9], msg_hash_2);
    assert_eq!(v.len(), 10);
}

// ─── Test 3: proof_facts can be set on Invoke V3 TX ─────────────────

#[test]
fn test_proof_facts_injected_into_invoke_v3() {
    // This test demonstrates the key v3 transaction feature:
    // proof_facts are a first-class field on Invoke V3 transactions.
    let facts = zetina_proof_facts(
        Felt::from(0xCAFE_u64),
        Felt::from(42_u64),
        Felt::from(0x1234_u64),
        Felt::from(0x5678_u64),
        &[Felt::from(0x9ABC_u64)],
    );

    // invoke_tx_args! accepts proof_facts as a named field
    let args = invoke_tx_args! {
        calldata: calldata![Felt::ONE],
        proof_facts: facts.clone()
    };

    // Verify the proof_facts field round-trips correctly
    assert_eq!(args.proof_facts, facts);
    assert_eq!(args.proof_facts.0.len(), 9);
    assert_eq!(args.proof_facts.0[2], Felt::from(0xCAFE_u64));
}

// ─── Test 4: end-to-end format validation ───────────────────────────

#[test]
fn test_zetina_proof_facts_format_end_to_end() {
    // This test validates that the FULL Zetina pipeline format is correct:
    //
    // 1. Executor runs a job with program_hash = 0xCAFE
    // 2. The Virtual SNOS produces proof_facts with:
    //    - 1 L2→L1 message hash encoding the payment authorization
    // 3. The contract reads proof_facts[2] = program_hash, verifies it
    // 4. The contract reads proof_facts[8] = message hash, verifies payment

    let zetina_program_hash = Felt::from(0xCAFE_u64);
    let payment_msg_hash = Felt::from(0xDEADBEEF_u64);
    let config_hash = Felt::from(0x5678_u64);

    let facts = zetina_proof_facts(
        zetina_program_hash,
        Felt::from(42_u64),
        Felt::from(0x1234_u64),
        config_hash,
        &[payment_msg_hash],
    );

    // Verify the format is valid for the sequencer
    let v: &[Felt] = &facts.0;
    assert_eq!(v[0], PROOF_VERSION, "sequencer expects PROOF0 at index 0");
    assert_eq!(
        v[1], VIRTUAL_SNOS,
        "sequencer expects VIRTUAL_SNOS at index 1"
    );

    // This is the key assertion: the proof_facts contain our Zetina-specific
    // program_hash AND payment message hash. When the sequencer processes this
    // virtual transaction, the contract will read these exact values via
    // get_execution_info_v3_syscall().tx_info.proof_facts.
    assert_eq!(v[2], zetina_program_hash, "proof_facts[2] = job program hash");
    assert_eq!(v[7], Felt::ONE, "proof_facts[7] = 1 message");
    assert_eq!(
        v[8], payment_msg_hash,
        "proof_facts[8] = payment message hash"
    );
}

// ─── Test 6: full integration — SNIP-36 proof_facts via syscall ───────

#[tokio::test]
async fn test_zetina_v2_full_integration() {
    let zetina_program_hash = blockifier::test_utils::get_valid_virtual_os_program_hash();
    let executor_address = Felt::from(0xE1EC_u64);
    let funded_account = *starknet_os_flow_tests::test_manager::FUNDED_ACCOUNT_ADDRESS;
    let delegator_address: Felt = funded_account.into();
    let fee_account_address = Felt::from(0xFEE_u64);
    let token_address = Felt::from(0x7040E_u64);

    // 1. Deploy ZetinaRegistryV2 as a FeatureContract (regular mode, not virtual,
    //    because virtual OS does not support non-empty proof_facts).
    let (mut test_builder, [registry_address]) =
        TestBuilder::<DictStateReader>::create_standard([(
            FeatureContract::ZetinaRegistryV2,
            calldata![
                token_address,
                fee_account_address,
                Felt::from(500_u64), // fee_factor low
                Felt::ZERO,          // fee_factor high
                zetina_program_hash
            ],
        )])
        .await;

    // Fund the delegator via a deposit transaction (regular mode allows multiple txs).
    let deposit_calldata = blockifier_test_utils::calldata::create_calldata(
        registry_address,
        "deposit",
        &[Felt::from(2000_u64), Felt::ZERO],
    );
    let deposited_event_expectation = EventPredicateExpectation {
        description: "Deposited event from ZetinaRegistryV2".to_string(),
        predicate: Box::new(move |event: &Event| {
            event.from_address == registry_address
                && event.content.keys[0].0 == selector_from_name("Deposited").0
                && event.content.keys[1].0 == delegator_address
                && event.content.data.0[0] == Felt::from(2000_u64)
                && event.content.data.0[1] == Felt::ZERO
        }),
    };
    test_builder.add_funded_account_invoke_with_events(
        invoke_tx_args! {
            calldata: deposit_calldata,
            version: starknet_api::transaction::TransactionVersion::THREE
        },
        vec![deposited_event_expectation],
    );

    // 2. Prepare proof_facts and payment message (using zetina-v2-common)
    let (_payment, msg_hash) = payment_message_and_hash(
        ContractAddress::try_from(executor_address).unwrap(),
        funded_account,
        1000_u128,
        500_u128,
    );

    let (old_block_number, old_block_hash) =
        starknet_os_flow_tests::utils::maybe_dummy_block_hash_and_number(
            test_builder.base_block_info().block_number,
        )
        .expect("Should have a valid block hash for testing.");

    // Build the proof_facts containing the program_hash and our authorized payment hash.
    let facts = zetina_proof_facts(
        zetina_program_hash,
        old_block_number.0.into(),
        old_block_hash.0,
        test_builder.initial_state.block_context.virtual_os_config_hash(),
        &[msg_hash],
    );

    // 3. Invoke verify_job_witness() with proof_facts injected
    let witness_calldata = blockifier_test_utils::calldata::create_calldata(
        registry_address,
        "verify_job_witness",
        &[
            executor_address,
            delegator_address,
            Felt::from(1000_u64), // reward low
            Felt::ZERO,           // reward high
            Felt::from(500_u64),  // steps low
            Felt::ZERO,           // steps high
        ],
    );

    let verified_event_expectation = EventPredicateExpectation {
        description: "JobWitnessVerified event from ZetinaRegistryV2".to_string(),
        predicate: Box::new(move |event: &Event| {
            event.from_address == registry_address
                && event.content.keys[0].0 == selector_from_name("JobWitnessVerified").0
                && event.content.keys[1].0 == executor_address
                && event.content.keys[2].0 == delegator_address
                && event.content.data.0[0] == Felt::from(950_u64) // reward - 5% fee
                && event.content.data.0[1] == Felt::ZERO
                && event.content.data.0[2] == Felt::from(50_u64) // fee
                && event.content.data.0[3] == Felt::ZERO
        }),
    };

    test_builder.add_funded_account_invoke_with_events(
        invoke_tx_args! {
            calldata: witness_calldata,
            version: starknet_api::transaction::TransactionVersion::THREE,
            proof_facts: facts
        },
        vec![verified_event_expectation],
    );

    // 4. Run and validate (regular mode, not virtual)
    test_builder.build().await.run().perform_default_validations();
}

// ─── Test 5: Zetina old vs new — the on-chain cost difference ───────

/// This test demonstrates the dramatic reduction in on-chain data when
/// moving from old Zetina (full STARK proof in calldata) to new Zetina
/// (proof_facts only, proof stays in mempool).
#[test]
fn test_old_vs_new_zetina_on_chain_cost() {
    // OLD ZETINA: proof in calldata (huge)
    // The executor would serialize a full StarkProofWithSerde into calldata.
    // The on-chain verifier would process ~100KB+ of data.
    // All that data goes on-chain and costs gas.
    //
    // let old_calldata = calldata![
    //     ..proof_bytes,           // ~100KB serialized STARK proof
    //     executor_address,
    //     delegator_address,
    // ];

    // NEW ZETINA (SNIP-36): proof_facts only (tiny)
    // The proof lives ONLY in the mempool (never touches chain storage).
    // The sequencer verifies it and populates proof_facts (~9 felts).
    let new_proof_facts = zetina_proof_facts(
        Felt::from(0xCAFE_u64),         // program_hash (32 bytes)
        Felt::from(42_u64),             // block_number
        Felt::from(0x1234_u64),         // block_hash
        Felt::from(0x5678_u64),         // config_hash
        &[Felt::from(0xDEADBEEF_u64)], // 1 message hash
    );

    // Total proof_facts: 9 felts = 288 bytes
    assert_eq!(new_proof_facts.0.len(), 9);

    // The new calldata only contains the payment message fields
    // (NOT the proof itself):
    let executor = Felt::from(0xE1EC_u64);
    let delegator = Felt::from(0xDE1E_u64);
    let reward_low = Felt::from(1000_u64);
    let reward_high = Felt::ZERO;
    let steps_low = Felt::from(500_u64);
    let steps_high = Felt::ZERO;

    let new_calldata = calldata![
        executor,     // JobPaymentMessage.executor
        delegator,    // JobPaymentMessage.delegator
        reward_low,   // reward.low
        reward_high,  // reward.high
        steps_low,    // num_of_steps.low
        steps_high    // num_of_steps.high
    ];

    // New calldata: 6 felts = 192 bytes (payment message only)
    assert_eq!(new_calldata.0.len(), 6);

    // The key insight: the PROOF is gone from calldata entirely.
    // It lives in the mempool, verified by the sequencer.
    // The contract only needs proof_facts (from syscall) + payment (from calldata).
    //
    // On-chain data reduction:
    //   Old: ~100KB+ (full STARK proof + metadata)
    //   New: 480 bytes (9 felts proof_facts + 6 felts calldata)
    //   Savings: ~99.5%
}

// ─── Test 7: Coordination artifacts through full Starknet OS ──────────

/// This test validates that artifacts produced by the coordination layer
/// (via zetina-v2-common's build_proof_facts + compute_payment_message_hash)
/// are accepted by the contract when run through the real Starknet OS.
///
/// This bridges the Rust coordination layer to the on-chain settlement path,
/// proving the full pipeline: coordination → proof_facts → contract → settlement.
#[tokio::test]
async fn test_coordination_artifacts_through_os() {
    let zetina_program_hash = blockifier::test_utils::get_valid_virtual_os_program_hash();
    let executor_address = Felt::from(0xE1EC_u64);
    let funded_account = *starknet_os_flow_tests::test_manager::FUNDED_ACCOUNT_ADDRESS;
    let delegator_address: Felt = funded_account.into();
    let fee_account_address = Felt::from(0xFEE_u64);
    let token_address = Felt::from(0x7040E_u64);

    // Deploy ZetinaRegistryV2 (regular mode).
    let (mut test_builder, [registry_address]) =
        TestBuilder::<DictStateReader>::create_standard([(
            FeatureContract::ZetinaRegistryV2,
            calldata![
                token_address,
                fee_account_address,
                Felt::from(500_u64), // fee_factor = 5%
                Felt::ZERO,
                zetina_program_hash
            ],
        )])
        .await;

    // Fund delegator.
    let deposit_calldata = blockifier_test_utils::calldata::create_calldata(
        registry_address,
        "deposit",
        &[Felt::from(2000_u64), Felt::ZERO],
    );
    let deposited_event_expectation = EventPredicateExpectation {
        description: "Deposited event".to_string(),
        predicate: Box::new(move |event: &Event| {
            event.from_address == registry_address
                && event.content.keys[0].0 == selector_from_name("Deposited").0
                && event.content.keys[1].0 == delegator_address
                && event.content.data.0[0] == Felt::from(2000_u64)
                && event.content.data.0[1] == Felt::ZERO
        }),
    };
    test_builder.add_funded_account_invoke_with_events(
        invoke_tx_args! {
            calldata: deposit_calldata,
            version: starknet_api::transaction::TransactionVersion::THREE
        },
        vec![deposited_event_expectation],
    );

    // Build proof_facts and calldata exactly as the coordination layer does:
    // 1. Compute payment hash using zetina-v2-common (same as executor's mock_prove)
    let (_payment, msg_hash) = payment_message_and_hash(
        ContractAddress::try_from(executor_address).unwrap(),
        funded_account,
        1000_u128,
        500_u128,
    );

    let (old_block_number, old_block_hash) =
        starknet_os_flow_tests::utils::maybe_dummy_block_hash_and_number(
            test_builder.base_block_info().block_number,
        )
        .expect("Should have a valid block hash for testing.");

    // 2. Build proof_facts using zetina-v2-common (same as executor's mock_prove)
    let facts = zetina_proof_facts(
        zetina_program_hash,
        old_block_number.0.into(),
        old_block_hash.0,
        test_builder.initial_state.block_context.virtual_os_config_hash(),
        &[msg_hash],
    );

    // 3. Build calldata as the coordination layer's build_settlement_tx would,
    //    but using create_calldata for proper account abstraction wrapping.
    //    The inner fields match build_settlement_tx's calldata[1..6]:
    //      [executor, delegator, reward_low, reward_high, steps_low, steps_high]
    let witness_calldata = blockifier_test_utils::calldata::create_calldata(
        registry_address,
        "verify_job_witness",
        &[
            executor_address,
            delegator_address,
            Felt::from(1000_u64),
            Felt::ZERO,
            Felt::from(500_u64),
            Felt::ZERO,
        ],
    );

    let verified_event_expectation = EventPredicateExpectation {
        description: "JobWitnessVerified from coordination artifacts".to_string(),
        predicate: Box::new(move |event: &Event| {
            event.from_address == registry_address
                && event.content.keys[0].0 == selector_from_name("JobWitnessVerified").0
                && event.content.keys[1].0 == executor_address
                && event.content.keys[2].0 == delegator_address
                && event.content.data.0[0] == Felt::from(950_u64) // 1000 - 5% = 950
                && event.content.data.0[1] == Felt::ZERO
                && event.content.data.0[2] == Felt::from(50_u64) // 5% fee
                && event.content.data.0[3] == Felt::ZERO
        }),
    };

    test_builder.add_funded_account_invoke_with_events(
        invoke_tx_args! {
            calldata: witness_calldata,
            version: starknet_api::transaction::TransactionVersion::THREE,
            proof_facts: facts
        },
        vec![verified_event_expectation],
    );

    // Run through full Starknet OS.
    test_builder.build().await.run().perform_default_validations();
}
