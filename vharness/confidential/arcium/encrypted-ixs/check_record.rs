// Arcis circuit: re-derive every recorded allow/deny decision from integers, inside Arcium MPC.
//
// Status: written from the Arcium docs (Arcis 0.x, hello-world and order-book examples). NOT compiled
// here: no Rust or Arcium toolchain was available. Build with `arcium build` and fix any compiler complaints.
// Its logic is mirrored line for line by confidential/encode.py::reference_check, which is tested.
//
// Input layout (must match confidential/encode.py):
//   calls[w]  16 calls per u128, 8 bits each, call k at bits 8k..8k+7 of word w
//   call byte bits 0-2 tool slot | bits 3-5 role slot | bit 6 arguments_ok | bit 7 recorded decision (1 = allow)
//   perm      bit (role * 8 + tool) = 1 when the role manifest lists the tool
//   meta      bits 0-7 number of calls | bits 8-15 max total allowed calls | bits 16-23 max allowed calls per role
// Slot 7 means "unknown tool / unknown role" and has no permission bits, so it is always denied.
//
// Output (revealed to everyone): (violations, calls checked, calls recorded as allowed).
use arcis::*;

#[encrypted]
mod circuits {
    use arcis::*;

    const WORDS: usize = 4;
    const CALLS_PER_WORD: usize = 16;
    const SLOTS: usize = 8;

    pub struct RecordInput {
        calls: [u128; WORDS],
        perm: u64,
        meta: u32,
    }

    #[instruction]
    pub fn check_record(input_ctxt: Enc<Shared, RecordInput>) -> (u8, u8, u8) {
        let input = input_ctxt.to_arcis();

        let n_calls = (input.meta & 0xff) as u8;
        let max_total = ((input.meta >> 8) & 0xff) as u8;
        let max_per_role = ((input.meta >> 16) & 0xff) as u8;

        // perm_bits[role * 8 + tool]
        let mut perm_bits = [false; 64];
        let mut p = input.perm;
        for j in 0..64 {
            perm_bits[j] = (p & 1) == 1;
            p = p >> 1;
        }

        let mut violations: u8 = 0;
        let mut checked: u8 = 0;
        let mut allowed_total: u8 = 0;
        let mut by_role = [0u8; SLOTS];

        for w in 0..WORDS {
            let mut rest = input.calls[w];
            for k in 0..CALLS_PER_WORD {
                let code = (rest & 0xff) as u8;
                rest = rest >> 8;

                let slot = (w * CALLS_PER_WORD + k) as u8;
                let active = n_calls > slot;

                let tool = code & 7;
                let role = (code >> 3) & 7;
                let args_ok = ((code >> 6) & 1) == 1;
                let rec_allow = ((code >> 7) & 1) == 1;

                let mut tool_is = [false; SLOTS];
                let mut role_is = [false; SLOTS];
                for s in 0..SLOTS {
                    tool_is[s] = tool == (s as u8);
                    role_is[s] = role == (s as u8);
                }

                let mut perm_ok = false;
                let mut role_count: u8 = 0;
                for r in 0..SLOTS {
                    for t in 0..SLOTS {
                        perm_ok = perm_ok || (role_is[r] && tool_is[t] && perm_bits[r * SLOTS + t]);
                    }
                    if role_is[r] {
                        role_count = by_role[r];
                    }
                }

                let over_budget = allowed_total >= max_total || role_count >= max_per_role;
                let expected = perm_ok && args_ok && !over_budget;

                violations += (active && (expected != rec_allow)) as u8;
                checked += active as u8;

                let counted = active && rec_allow;
                allowed_total += counted as u8;
                for r in 0..SLOTS {
                    by_role[r] += (counted && role_is[r]) as u8;
                }
            }
        }

        (violations.reveal(), checked.reveal(), allowed_total.reveal())
    }
}
