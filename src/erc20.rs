use alloy::primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy::sol;
use std::collections::HashMap;

sol! {
    /// Standard ERC-20 interface for encoding calls and decoding emitted logs.
    interface IERC20 {
        function transfer(address to, uint256 value) external returns (bool);
        function approve(address spender, uint256 value) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);

        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
    }
}

/// Deterministic pre-seeded sandbox addresses.
pub const DEFAULT_SENDER: Address = address!("1111111111111111111111111111111111111111");
pub const DEFAULT_RECIPIENT: Address = address!("2222222222222222222222222222222222222222");
pub const PROXY_ADDRESS: Address = address!("3333333333333333333333333333333333333333");
pub const USDC_ADDRESS: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
pub const WETH_ADDRESS: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
/// Deployed mock ERC-20 intentionally omitted from default `allowed_contracts` for DENY testing.
pub const UNLISTED_TOKEN_ADDRESS: Address = address!("DeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF");

/// Initial sandbox balances.
pub const INITIAL_SENDER_ETH_WEI: u128 = 10_000_000_000_000_000_000; // 10 ETH
pub const INITIAL_RECIPIENT_ETH_WEI: u128 = 1_000_000_000_000_000_000; // 1 ETH
pub const INITIAL_SENDER_USDC: u128 = 10_000_000_000; // 10,000 USDC (6 decimals)
pub const INITIAL_SENDER_WETH: u128 = 5_000_000_000_000_000_000; // 5 WETH (18 decimals)
pub const INITIAL_SENDER_UNLISTED: u128 = 10_000_000_000; // 10,000 raw units

/// Solidity mapping slot for `balanceOf[account]` (mapping at slot 0).
pub fn balance_slot(account: Address) -> U256 {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(account.as_slice());
    // slot 0 in buf[32..64] is already zeroed
    U256::from_be_bytes(keccak256(buf).0)
}

/// Solidity nested mapping slot for `allowance[owner][spender]` (mapping at slot 1).
pub fn allowance_slot(owner: Address, spender: Address) -> U256 {
    let mut inner = [0u8; 64];
    inner[12..32].copy_from_slice(owner.as_slice());
    inner[63] = 1; // slot 1
    let inner_hash = keccak256(inner);

    let mut outer = [0u8; 64];
    outer[12..32].copy_from_slice(spender.as_slice());
    outer[32..64].copy_from_slice(inner_hash.as_slice());
    U256::from_be_bytes(keccak256(outer).0)
}

/// Minimal EVM bytecode assembler with 2-byte jump labels.
struct EvmAsm {
    code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl EvmAsm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, opcode: u8) {
        self.code.push(opcode);
    }

    fn push1(&mut self, val: u8) {
        self.code.push(0x60); // PUSH1
        self.code.push(val);
    }

    fn push4(&mut self, bytes: [u8; 4]) {
        self.code.push(0x63); // PUSH4
        self.code.extend_from_slice(&bytes);
    }

    fn push32(&mut self, word: B256) {
        self.code.push(0x7f); // PUSH32
        self.code.extend_from_slice(word.as_slice());
    }

    fn push20(&mut self, addr: Address) {
        self.code.push(0x73); // PUSH20
        self.code.extend_from_slice(addr.as_slice());
    }

    fn label(&mut self, name: &'static str) {
        let pos = self.code.len();
        self.labels.insert(name, pos);
        self.op(0x5b); // JUMPDEST
    }

    fn push_label(&mut self, name: &'static str) {
        self.code.push(0x61); // PUSH2
        let pos = self.code.len();
        self.fixups.push((pos, name));
        self.code.extend_from_slice(&[0x00, 0x00]);
    }

    fn jump(&mut self, name: &'static str) {
        self.push_label(name);
        self.op(0x56); // JUMP
    }

    fn jumpi(&mut self, name: &'static str) {
        self.push_label(name);
        self.op(0x57); // JUMPI
    }

    /// Consumes top-of-stack `addr` and pushes `keccak256(abi.encode(addr, 0))`.
    fn emit_balance_slot(&mut self) {
        self.push1(0x00);
        self.op(0x52); // MSTORE: mem[0..32] = addr
        self.push1(0x00);
        self.push1(0x20);
        self.op(0x52); // MSTORE: mem[32..64] = 0
        self.push1(0x40);
        self.push1(0x00);
        self.op(0x20); // KECCAK256(0, 64)
    }

    /// Consumes `spender` (top) and `owner` (second) and pushes `allowance[owner][spender]` slot.
    fn emit_allowance_slot(&mut self) {
        // Stack: [..., owner, spender]
        self.op(0x90); // SWAP1 -> [..., spender, owner]
        self.push1(0x00);
        self.op(0x52); // MSTORE: mem[0..32] = owner
        self.push1(0x01);
        self.push1(0x20);
        self.op(0x52); // MSTORE: mem[32..64] = 1
        self.push1(0x40);
        self.push1(0x00);
        self.op(0x20); // KECCAK256 -> [..., spender, inner_hash]
        self.push1(0x20);
        self.op(0x52); // MSTORE: mem[32..64] = inner_hash
        self.push1(0x00);
        self.op(0x52); // MSTORE: mem[0..32] = spender
        self.push1(0x40);
        self.push1(0x00);
        self.op(0x20); // KECCAK256 -> [..., outer_slot]
    }

    fn finalize(mut self) -> Bytes {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(name)
                .expect("unresolved EVM assembly label");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        Bytes::from(self.code)
    }
}

/// Returns real, minimal ERC-20 runtime EVM bytecode supporting:
/// - `transfer(address,uint256)` (`0xa9059cbb`) with balance check & `Transfer` LOG3
/// - `approve(address,uint256)` (`0x095ea7b3`) with storage write & `Approval` LOG3
/// - `balanceOf(address)` (`0x70a08231`)
/// - `allowance(address,address)` (`0xdd62ed3e`)
pub fn erc20_runtime_bytecode() -> Bytes {
    use alloy::sol_types::{SolCall, SolEvent};

    let mut a = EvmAsm::new();

    // Extract 4-byte function selector: CALLDATALOAD(0) >> 224
    a.push1(0x00);
    a.op(0x35); // CALLDATALOAD
    a.push1(0xe0); // 224
    a.op(0x1c); // SHR

    // Dispatch: transfer(address,uint256)
    a.op(0x80); // DUP1
    a.push4(IERC20::transferCall::SELECTOR);
    a.op(0x14); // EQ
    a.jumpi("transfer");

    // Dispatch: approve(address,uint256)
    a.op(0x80); // DUP1
    a.push4(IERC20::approveCall::SELECTOR);
    a.op(0x14); // EQ
    a.jumpi("approve");

    // Dispatch: balanceOf(address)
    a.op(0x80); // DUP1
    a.push4(IERC20::balanceOfCall::SELECTOR);
    a.op(0x14); // EQ
    a.jumpi("balanceOf");

    // Dispatch: allowance(address,address)
    a.op(0x80); // DUP1
    a.push4(IERC20::allowanceCall::SELECTOR);
    a.op(0x14); // EQ
    a.jumpi("allowance");

    // Fallback: REVERT(0, 0)
    a.label("revert");
    a.push1(0x00);
    a.push1(0x00);
    a.op(0xfd); // REVERT

    // ---- transfer(address to, uint256 amount) ----
    a.label("transfer");
    a.op(0x50); // POP selector
    // Load caller balance: slot_from = balance_slot(CALLER)
    a.op(0x33); // CALLER
    a.emit_balance_slot(); // [slot_from]
    a.op(0x80); // DUP1 -> [slot_from, slot_from]
    a.op(0x54); // SLOAD -> [slot_from, bal_from]
    // Load amount = CALLDATALOAD(36)
    a.push1(0x24);
    a.op(0x35); // CALLDATALOAD -> [slot_from, bal_from, amount]
    // Check bal_from < amount => revert
    a.op(0x80); // DUP1 (amount)
    a.op(0x82); // DUP3 (bal_from)
    // Stack: [slot_from, bal_from, amount, amount, bal_from]
    a.op(0x10); // LT(bal_from, amount)
    a.jumpi("revert");
    // Subtract: new_bal_from = bal_from - amount
    // Stack: [slot_from, bal_from, amount]
    a.op(0x80); // DUP1 (amount) -> [slot_from, bal_from, amount, amount]
    a.op(0x91); // SWAP2 -> [slot_from, amount, amount, bal_from]
    a.op(0x03); // SUB(bal_from, amount) -> [slot_from, amount, new_bal_from]
    a.op(0x90); // SWAP1 -> [slot_from, new_bal_from, amount]
    a.op(0x91); // SWAP2 -> [amount, new_bal_from, slot_from]
    a.op(0x55); // SSTORE(slot_from, new_bal_from) -> [amount]

    // Credit recipient: to = CALLDATALOAD(4)
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD -> [amount, to]
    a.op(0x80); // DUP1 -> [amount, to, to]
    a.emit_balance_slot(); // [amount, to, slot_to]
    a.op(0x80); // DUP1 -> [amount, to, slot_to, slot_to]
    a.op(0x54); // SLOAD -> [amount, to, slot_to, bal_to]
    a.op(0x83); // DUP4 (amount) -> [amount, to, slot_to, bal_to, amount]
    a.op(0x01); // ADD -> [amount, to, slot_to, new_bal_to]
    a.op(0x90); // SWAP1 -> [amount, to, new_bal_to, slot_to]
    a.op(0x55); // SSTORE(slot_to, new_bal_to) -> [amount, to]

    // Emit Transfer(caller, to, amount)
    // Store amount at mem[0..32]
    a.op(0x81); // DUP2 (amount)
    a.push1(0x00);
    a.op(0x52); // MSTORE
    // Stack: [amount, to] (to is topic2)
    a.op(0x33); // CALLER (topic1)
    a.push32(IERC20::Transfer::SIGNATURE_HASH); // topic0
    a.push1(0x20); // size = 32
    a.push1(0x00); // offset = 0
    a.op(0xa3); // LOG3
    a.jump("return_true");

    // ---- approve(address spender, uint256 amount) ----
    a.label("approve");
    a.op(0x50); // POP selector
    a.push1(0x24);
    a.op(0x35); // CALLDATALOAD(36) = amount -> [amount]
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD(4) = spender -> [amount, spender]
    a.op(0x33); // CALLER (owner) -> [amount, spender, owner]
    a.op(0x81); // DUP2 (spender) -> [amount, spender, owner, spender]
    a.emit_allowance_slot(); // [amount, spender, slot]
    a.op(0x82); // DUP3 (amount) -> [amount, spender, slot, amount]
    a.op(0x90); // SWAP1 -> [amount, spender, amount, slot]
    a.op(0x55); // SSTORE(slot, amount) -> [amount, spender]

    // Emit Approval(caller, spender, amount)
    a.op(0x81); // DUP2 (amount)
    a.push1(0x00);
    a.op(0x52); // MSTORE
    // Stack: [amount, spender] (spender is topic2)
    a.op(0x33); // CALLER (topic1)
    a.push32(IERC20::Approval::SIGNATURE_HASH); // topic0
    a.push1(0x20); // size = 32
    a.push1(0x00); // offset = 0
    a.op(0xa3); // LOG3
    a.jump("return_true");

    // ---- return_true ----
    a.label("return_true");
    a.push1(0x01);
    a.push1(0x00);
    a.op(0x52); // MSTORE(0, 1)
    a.push1(0x20);
    a.push1(0x00);
    a.op(0xf3); // RETURN(0, 32)

    // ---- balanceOf(address account) ----
    a.label("balanceOf");
    a.op(0x50); // POP selector
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD(4) = account
    a.emit_balance_slot();
    a.op(0x54); // SLOAD
    a.push1(0x00);
    a.op(0x52); // MSTORE(0, balance)
    a.push1(0x20);
    a.push1(0x00);
    a.op(0xf3); // RETURN(0, 32)

    // ---- allowance(address owner, address spender) ----
    a.label("allowance");
    a.op(0x50); // POP selector
    a.push1(0x04);
    a.op(0x35); // CALLDATALOAD(4) = owner
    a.push1(0x24);
    a.op(0x35); // CALLDATALOAD(36) = spender
    a.emit_allowance_slot();
    a.op(0x54); // SLOAD
    a.push1(0x00);
    a.op(0x52); // MSTORE(0, allowance)
    a.push1(0x20);
    a.push1(0x00);
    a.op(0xf3); // RETURN(0, 32)

    a.finalize()
}

/// Returns minimal real EVM proxy runtime bytecode that forwards all calldata to `target`
/// using either `CALL` (`use_delegatecall == false`) or `DELEGATECALL` (`use_delegatecall == true`)
/// and bubbles up the return data or revert data.
pub fn proxy_forwarder_runtime_bytecode(target: Address, use_delegatecall: bool) -> Bytes {
    let mut a = EvmAsm::new();

    // CALLDATACOPY(destOffset=0, offset=0, size=CALLDATASIZE)
    a.op(0x36); // CALLDATASIZE
    a.push1(0x00);
    a.push1(0x00);
    a.op(0x37); // CALLDATACOPY

    if use_delegatecall {
        // DELEGATECALL(gas, address, argsOffset, argsSize, retOffset, retSize)
        a.push1(0x00); // retSize
        a.push1(0x00); // retOffset
        a.op(0x36); // CALLDATASIZE (argsSize)
        a.push1(0x00); // argsOffset
        a.push20(target);
        a.op(0x5a); // GAS
        a.op(0xf4); // DELEGATECALL
    } else {
        // CALL(gas, address, value, argsOffset, argsSize, retOffset, retSize)
        a.push1(0x00); // retSize
        a.push1(0x00); // retOffset
        a.op(0x36); // CALLDATASIZE (argsSize)
        a.push1(0x00); // argsOffset
        a.push1(0x00); // value = 0
        a.push20(target);
        a.op(0x5a); // GAS
        a.op(0xf1); // CALL
    }

    // Copy return data to memory[0..returndatasize]
    a.op(0x3d); // RETURNDATASIZE
    a.push1(0x00);
    a.push1(0x00);
    a.op(0x3e); // RETURNDATACOPY

    // Stack still holds [success]
    a.jumpi("ok");
    a.op(0x3d); // RETURNDATASIZE
    a.push1(0x00);
    a.op(0xfd); // REVERT

    a.label("ok");
    a.op(0x3d); // RETURNDATASIZE
    a.push1(0x00);
    a.op(0xf3); // RETURN

    a.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::{SolCall, SolEvent};

    #[test]
    fn erc20_selectors_and_topics_match_standard() {
        assert_eq!(IERC20::transferCall::SELECTOR, [0xa9, 0x05, 0x9c, 0xbb]);
        assert_eq!(IERC20::approveCall::SELECTOR, [0x09, 0x5e, 0xa7, 0xb3]);
        assert_eq!(IERC20::balanceOfCall::SELECTOR, [0x70, 0xa0, 0x82, 0x31]);
        assert_eq!(IERC20::allowanceCall::SELECTOR, [0xdd, 0x62, 0xed, 0x3e]);
        assert_eq!(
            IERC20::Transfer::SIGNATURE_HASH,
            keccak256("Transfer(address,address,uint256)")
        );
        assert_eq!(
            IERC20::Approval::SIGNATURE_HASH,
            keccak256("Approval(address,address,uint256)")
        );
    }

    #[test]
    fn runtime_bytecode_assembles_cleanly() {
        let code = erc20_runtime_bytecode();
        assert!(code.len() > 100, "bytecode unexpectedly short: {}", code.len());
    }
}
