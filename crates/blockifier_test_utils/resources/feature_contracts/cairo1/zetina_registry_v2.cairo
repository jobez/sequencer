use starknet::ContractAddress;
use core::poseidon::poseidon_hash_span;

/// Marker: "PROOF0" — identifies the proof facts version.
pub const PROOF_VERSION: felt252 = 0x50524f4f4630;

/// Marker: "VIRTUAL_SNOS" — identifies this as a Virtual SNOS proof.
pub const VIRTUAL_SNOS: felt252 = 0x5649525455414c5f534e4f53;

/// Marker: "VIRTUAL_SNOS0" — the virtual OS output version.
pub const VIRTUAL_OS_OUTPUT_VERSION: felt252 = 0x5649525455414c5f534e4f5330;

/// Minimum number of elements in a valid proof_facts array (header fields only, 0 messages).
const MIN_PROOF_FACTS_LEN: u32 = 8;

/// Parsed SNOS proof facts header.
#[derive(Drop, Copy, Debug, PartialEq)]
pub struct SnosProofFacts {
    pub program_hash: felt252,
    pub block_number: felt252,
    pub block_hash: felt252,
    pub config_hash: felt252,
}

/// Payment message encoding the job settlement terms.
/// This is passed in calldata and verified against proof_facts message hashes.
#[derive(Drop, Copy, Serde, Debug, PartialEq)]
pub struct JobPaymentMessage {
    /// Address that executed the job (receives reward).
    pub executor: ContractAddress,
    /// Address that delegated the job (pays reward).
    pub delegator: ContractAddress,
    /// Reward amount in token units.
    pub reward: u256,
    /// Number of steps in the job execution.
    pub num_of_steps: u256,
}

/// Interface for the Zetina Registry V2 (SNIP-36 native).
#[starknet::interface]
pub trait IZetinaRegistryV2<TContractState> {
    fn deposit(ref self: TContractState, amount: u256);
    fn withdraw(ref self: TContractState, amount: u256);
    fn balance(self: @TContractState, account: ContractAddress) -> u256;
    fn verify_job_witness_explicit(
        ref self: TContractState,
        proof_facts: Span<felt252>,
        payment: JobPaymentMessage,
    );
    fn verify_job_witness(
        ref self: TContractState,
        payment: JobPaymentMessage,
    );
}

/// Parses the header of a proof_facts array into SnosProofFacts.
pub fn parse_snos_proof_facts(facts: Span<felt252>) -> SnosProofFacts {
    assert(facts.len() >= MIN_PROOF_FACTS_LEN, 'proof_facts too short');

    // Validate markers
    let proof_version = *facts.at(0);
    assert(proof_version == PROOF_VERSION, 'bad PROOF_VERSION marker');

    let variant = *facts.at(1);
    assert(variant == VIRTUAL_SNOS, 'bad VIRTUAL_SNOS marker');

    let output_version = *facts.at(3);
    assert(output_version == VIRTUAL_OS_OUTPUT_VERSION, 'bad output version marker');

    SnosProofFacts {
        program_hash: *facts.at(2),
        block_number: *facts.at(4),
        block_hash: *facts.at(5),
        config_hash: *facts.at(6),
    }
}

/// Extracts the L2→L1 message hashes from proof_facts.
pub fn extract_message_hashes(facts: Span<felt252>) -> Span<felt252> {
    assert(facts.len() >= MIN_PROOF_FACTS_LEN, 'proof_facts too short');

    let n_messages_felt = *facts.at(7);
    let n_messages: u32 = n_messages_felt.try_into().expect('n_messages overflow');

    let expected_len = MIN_PROOF_FACTS_LEN + n_messages;
    assert(facts.len() >= expected_len, 'proof_facts truncated');

    facts.slice(MIN_PROOF_FACTS_LEN, n_messages)
}

/// Computes the Poseidon hash of a JobPaymentMessage.
pub fn compute_payment_message_hash(msg: @JobPaymentMessage) -> felt252 {
    let from_felt: felt252 = (*msg.delegator).into();
    let to_felt: felt252 = (*msg.executor).into();

    let payload_size: felt252 = 4;

    let mut data: Array<felt252> = array![
        from_felt,
        to_felt,
        payload_size,
        (*msg.reward.low).into(),
        (*msg.reward.high).into(),
        (*msg.num_of_steps.low).into(),
        (*msg.num_of_steps.high).into(),
    ];

    poseidon_hash_span(data.span())
}

/// Verifies that a JobPaymentMessage hash exists in the authorized message_hashes.
pub fn verify_message_authorized(
    msg: @JobPaymentMessage, message_hashes: Span<felt252>,
) {
    let hash = compute_payment_message_hash(msg);

    let mut found = false;
    let mut i: u32 = 0;
    while i < message_hashes.len() {
        if *message_hashes.at(i) == hash {
            found = true;
            break;
        }
        i += 1;
    };

    assert(found, 'unauthorized payment message');
}

#[starknet::contract]
pub mod ZetinaRegistryV2 {
    use starknet::{ContractAddress, get_caller_address};
    use starknet::info::SyscallResultTrait;
    use starknet::info::v3::TxInfo as TxInfoV3;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::{
        IZetinaRegistryV2, JobPaymentMessage, parse_snos_proof_facts, extract_message_hashes,
        verify_message_authorized
    };

    const FEE_DIVISOR: u256 = 10000;

    #[storage]
    struct Storage {
        token: ContractAddress,
        fee_account: ContractAddress,
        fee_factor: u256,
        expected_program_hash: felt252,
        balances: Map<ContractAddress, u256>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Deposited: Deposited,
        Withdrawn: Withdrawn,
        JobWitnessVerified: JobWitnessVerified,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Deposited {
        #[key]
        pub account: ContractAddress,
        pub amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Withdrawn {
        #[key]
        pub account: ContractAddress,
        pub amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct JobWitnessVerified {
        #[key]
        pub executor: ContractAddress,
        #[key]
        pub delegator: ContractAddress,
        pub reward: u256,
        pub fee: u256,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        token: ContractAddress,
        fee_account: ContractAddress,
        fee_factor: u256,
        expected_program_hash: felt252,
    ) {
        self.token.write(token);
        self.fee_account.write(fee_account);
        self.fee_factor.write(fee_factor);
        self.expected_program_hash.write(expected_program_hash);
    }

    #[abi(embed_v0)]
    impl ZetinaRegistryV2Impl of IZetinaRegistryV2<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            let caller = get_caller_address();
            let current = self.balances.read(caller);
            self.balances.write(caller, current + amount);
            self.emit(Deposited { account: caller, amount });
        }

        fn withdraw(ref self: ContractState, amount: u256) {
            let caller = get_caller_address();
            let current = self.balances.read(caller);
            assert(current >= amount, 'insufficient balance');
            self.balances.write(caller, current - amount);
            self.emit(Withdrawn { account: caller, amount });
        }

        fn balance(self: @ContractState, account: ContractAddress) -> u256 {
            self.balances.read(account)
        }

        fn verify_job_witness_explicit(
            ref self: ContractState,
            proof_facts: Span<felt252>,
            payment: JobPaymentMessage,
        ) {
            self._verify_job_witness_internal(proof_facts, payment);
        }

        fn verify_job_witness(
            ref self: ContractState,
            payment: JobPaymentMessage,
        ) {
            let info = starknet::syscalls::get_execution_info_v3_syscall().unwrap_syscall().unbox();
            let tx_info: TxInfoV3 = info.tx_info.unbox();
            let proof_facts = tx_info.proof_facts;
            self._verify_job_witness_internal(proof_facts, payment);
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn _verify_job_witness_internal(
            ref self: ContractState,
            proof_facts: Span<felt252>,
            payment: JobPaymentMessage,
        ) {
            let header = parse_snos_proof_facts(proof_facts);
            let expected_hash = self.expected_program_hash.read();
            assert(header.program_hash == expected_hash, 'wrong program hash');

            let message_hashes = extract_message_hashes(proof_facts);
            verify_message_authorized(@payment, message_hashes);

            let fee = payment.reward * self.fee_factor.read() / FEE_DIVISOR;
            let executor_reward = payment.reward - fee;

            let delegator_balance = self.balances.read(payment.delegator);
            assert(delegator_balance >= payment.reward, 'delegator insufficient funds');
            self.balances.write(payment.delegator, delegator_balance - payment.reward);

            let executor_balance = self.balances.read(payment.executor);
            self.balances.write(payment.executor, executor_balance + executor_reward);

            let fee_account = self.fee_account.read();
            let fee_balance = self.balances.read(fee_account);
            self.balances.write(fee_account, fee_balance + fee);

            self.emit(JobWitnessVerified {
                executor: payment.executor,
                delegator: payment.delegator,
                reward: executor_reward,
                fee,
            });
        }
    }
}
