//! Records every contract a step touches (spec §5.5 item 5).

use std::collections::BTreeSet;

use alloy_primitives::{Address, U256};
use revm::Inspector;
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::interpreter_types::Jumps;
use revm::interpreter::{CallInputs, CallOutcome, Interpreter};

const BALANCE: u8 = 0x31;
const EXTCODESIZE: u8 = 0x3b;
const EXTCODECOPY: u8 = 0x3c;
const EXTCODEHASH: u8 = 0x3f;
const BLOBHASH: u8 = 0x49;
const BLOBBASEFEE: u8 = 0x4a;
const SELFDESTRUCT: u8 = 0xff;

/// Collects the targets of CALL / STATICCALL / DELEGATECALL / CALLCODE (both the
/// storage context and the code address) and of EXTCODE* / BALANCE / SELFDESTRUCT,
/// at every call depth.
///
/// It also flags opcodes whose value the evaluator cannot reproduce faithfully from
/// the verified header alone (blob opcodes depend on per-fork blob parameters). A step
/// that executes one does not hold.
#[derive(Debug, Default)]
pub struct TouchRecorder {
    pub touched: BTreeSet<Address>,
    pub unsupported_opcode: Option<u8>,
}

fn addr_from_word(w: U256) -> Address {
    Address::from_word(w.into())
}

impl<CTX> Inspector<CTX, EthInterpreter> for TouchRecorder {
    fn step(&mut self, interp: &mut Interpreter<EthInterpreter>, _ctx: &mut CTX) {
        let op = interp.bytecode.opcode();
        match op {
            BALANCE | EXTCODESIZE | EXTCODECOPY | EXTCODEHASH | SELFDESTRUCT => {
                if let Ok(w) = interp.stack.peek(0) {
                    self.touched.insert(addr_from_word(w));
                }
            }
            BLOBHASH | BLOBBASEFEE => {
                self.unsupported_opcode.get_or_insert(op);
            }
            _ => {}
        }
    }

    fn call(&mut self, _ctx: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        self.touched.insert(inputs.target_address);
        self.touched.insert(inputs.bytecode_address);
        None
    }
}
