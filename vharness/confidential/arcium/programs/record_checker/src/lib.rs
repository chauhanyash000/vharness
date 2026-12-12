// Solana program (an Arcium MXE) that queues the `check_record` circuit and publishes its verdict as events.
//
// Status: written from the Arcium docs (Hello World and "Solana program overview", account structs copied from there).
// NOT compiled or deployed here: no Rust, Anchor or Arcium toolchain was available. Generate a project with
// `arcium init record-checker`, replace its program lib.rs with this file, and let `arcium build` report mismatches.
// The generated callback output type (`CheckRecordOutput`) may differ in shape from the destructuring below.
//
// Event layouts are read by confidential/check_onchain.py. If you change a field, change decode_event() there.
use anchor_lang::prelude::*;
use arcium_anchor::prelude::*;

const COMP_DEF_OFFSET_CHECK_RECORD: u32 = comp_def_offset("check_record");

declare_id!("YOUR_PROGRAM_ID_HERE"); // `arcium init` generates this; keep it in sync with `anchor keys sync`

#[arcium_program]
pub mod record_checker {
    use super::*;

    /// Run once after deploying.
    pub fn init_check_record_comp_def(ctx: Context<InitCheckRecordCompDef>) -> Result<()> {
        init_computation_def(ctx.accounts, None)?;
        Ok(())
    }

    /// Queue the circuit over an encrypted encoding of a vharness record.
    /// `tip` is the record's chain tip (the value anchor.py writes in its Memo). `enc_hash` is sha256 of the
    /// plaintext integers, computed by confidential/encode.py. Both are public and are only labels: the verdict
    /// counts come from the circuit.
    pub fn submit_record(
        ctx: Context<SubmitRecord>,
        computation_offset: u64,
        calls: [[u8; 32]; 4],
        perm: [u8; 32],
        meta: [u8; 32],
        pub_key: [u8; 32],
        nonce: u128,
        tip: [u8; 32],
        enc_hash: [u8; 32],
        n_calls: u8,
    ) -> Result<()> {
        // Argument order must mirror the struct RecordInput { calls: [u128; 4], perm: u64, meta: u32 }.
        let args = ArgBuilder::new()
            .x25519_pubkey(pub_key)
            .plaintext_u128(nonce)
            .encrypted_u128(calls[0])
            .encrypted_u128(calls[1])
            .encrypted_u128(calls[2])
            .encrypted_u128(calls[3])
            .encrypted_u64(perm)
            .encrypted_u32(meta)
            .build();

        ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

        emit!(CheckQueued {
            computation: ctx.accounts.computation_account.key(),
            submitter: ctx.accounts.payer.key(),
            tip,
            enc_hash,
            n_calls,
        });

        queue_computation(
            ctx.accounts,
            computation_offset,
            args,
            vec![CheckRecordCallback::callback_ix(
                computation_offset,
                &ctx.accounts.mxe_account,
                &[],
            )?],
            1, // callback transactions
            0, // priority fee, microlamports
            0, // callback compute limit: derive from simulation
        )?;
        Ok(())
    }

    #[arcium_callback(encrypted_ix = "check_record")]
    pub fn check_record_callback(
        ctx: Context<CheckRecordCallback>,
        output: SignedComputationOutputs<CheckRecordOutput>,
    ) -> Result<()> {
        // verify_output checks the cluster's signature, so only a real MPC result reaches the emit! below.
        let (violations, checked, allowed) = match output.verify_output(
            &ctx.accounts.cluster_account,
            &ctx.accounts.computation_account,
        ) {
            Ok(CheckRecordOutput { field_0 }) => (field_0.field_0, field_0.field_1, field_0.field_2),
            Err(e) => {
                msg!("Error: {}", e);
                return Err(ErrorCode::AbortedComputation.into());
            }
        };

        emit!(CheckVerdict {
            computation: ctx.accounts.computation_account.key(),
            violations,
            checked,
            allowed,
        });
        Ok(())
    }
}

#[event]
pub struct CheckQueued {
    pub computation: Pubkey,
    pub submitter: Pubkey,
    pub tip: [u8; 32],
    pub enc_hash: [u8; 32],
    pub n_calls: u8,
}

#[event]
pub struct CheckVerdict {
    pub computation: Pubkey,
    pub violations: u8,
    pub checked: u8,
    pub allowed: u8,
}

#[queue_computation_accounts("check_record", payer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct SubmitRecord<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(
        init_if_needed,
        space = 9,
        payer = payer,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, ArciumSignerAccount>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut, address = derive_mempool_pda!(mxe_account))]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(mut, address = derive_execpool_pda!(mxe_account))]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(mut, address = derive_comp_pda!(computation_offset, mxe_account))]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_CHECK_RECORD))]
    pub comp_def_account: Box<Account<'info, ComputationDefinitionAccount>>,
    #[account(mut, address = derive_cluster_pda!(mxe_account))]
    pub cluster_account: Box<Account<'info, Cluster>>,
    #[account(mut, address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS)]
    pub pool_account: Account<'info, FeePool>,
    #[account(mut, address = ARCIUM_CLOCK_ACCOUNT_ADDRESS)]
    pub clock_account: Account<'info, ClockAccount>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("check_record")]
#[derive(Accounts)]
pub struct CheckRecordCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_CHECK_RECORD))]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    /// CHECK: computation_account, checked by arcium program via constraints in the callback context.
    pub computation_account: UncheckedAccount<'info>,
    #[account(address = derive_cluster_pda!(mxe_account))]
    pub cluster_account: Account<'info, Cluster>,
    #[account(address = ::arcium_anchor::solana_instructions_sysvar::ID)]
    /// CHECK: instructions_sysvar, checked by the account constraint
    pub instructions_sysvar: UncheckedAccount<'info>,
}

#[init_computation_definition_accounts("check_record", payer)]
#[derive(Accounts)]
pub struct InitCheckRecordCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, address = derive_mxe_pda!())]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    #[account(mut, address = derive_mxe_lut_pda!(mxe_account.lut_offset_slot))]
    /// CHECK: address_lookup_table, checked by arcium program.
    pub address_lookup_table: UncheckedAccount<'info>,
    #[account(address = LUT_PROGRAM_ID)]
    /// CHECK: lut_program is the Address Lookup Table program.
    pub lut_program: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

#[error_code]
pub enum ErrorCode {
    #[msg("The computation was aborted")]
    AbortedComputation,
    #[msg("Cluster not set")]
    ClusterNotSet,
}
