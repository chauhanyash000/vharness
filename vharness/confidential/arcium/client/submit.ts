// Encrypts a vharness record's circuit input, queues the `check_record` computation on Arcium, waits for the MPC
// verdict, and prints it next to the value the Python reference circuit predicted.
//
// Status: written from the Arcium docs (Hello World test and "Encrypting inputs"). NOT compiled or run here: no
// Node or Arcium toolchain was available. Treat import names as the first thing to check if `tsc` complains.
//
// Setup, inside a project created with `arcium init record-checker` (see confidential/README.md):
//   cp confidential/arcium/client/submit.ts tests/submit.ts
//   python3 confidential/encode.py out/record.json --out circuit_input.json
//   ANCHOR_PROVIDER_URL=<devnet rpc> ANCHOR_WALLET=~/.config/solana/id.json CLUSTER_OFFSET=456 \
//     npx ts-node tests/submit.ts circuit_input.json
//
// The wallet that runs this becomes `submitter` in the CheckQueued event. The public checker only accepts the
// harness key, so run this with the harness keypair (.harness/key.json is already in Solana CLI format).
import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import {
  RescueCipher,
  x25519,
  getMXEPublicKey,
  getMXEAccAddress,
  getMempoolAccAddress,
  getCompDefAccAddress,
  getCompDefAccOffset,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  getClusterAccAddress,
  awaitComputationFinalization,
  deserializeLE,
} from "@arcium-hq/client";
import { RecordChecker } from "../target/types/record_checker";

const hex = (s: string): number[] => Array.from(Buffer.from(s, "hex"));

async function mxePublicKey(provider: anchor.AnchorProvider, programId: anchor.web3.PublicKey) {
  for (let i = 0; i < 20; i++) {
    const k = await getMXEPublicKey(provider, programId);
    if (k) return k;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("MXE public key not available. Is the MXE initialised on this cluster?");
}

async function main() {
  const input = JSON.parse(readFileSync(process.argv[2] ?? "circuit_input.json", "utf8"));
  const clusterOffset = Number(process.env.CLUSTER_OFFSET ?? 456); // devnet cluster
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.RecordChecker as Program<RecordChecker>;

  // Plaintext order must equal struct RecordInput in encrypted-ixs/check_record.rs:
  // calls[0..3] (u128), perm (u64), meta (u32).
  const plaintext = [...input.calls, input.perm, input.meta].map((x: string) => BigInt(x));

  const privateKey = x25519.utils.randomSecretKey();
  const publicKey = x25519.getPublicKey(privateKey);
  const shared = x25519.getSharedSecret(privateKey, await mxePublicKey(provider, program.programId));
  const cipher = new RescueCipher(shared);
  const nonce = randomBytes(16);
  const ct = cipher.encrypt(plaintext, nonce);

  const computationOffset = new anchor.BN(randomBytes(8), "hex");
  const computationAccount = getComputationAccAddress(clusterOffset, computationOffset);

  const verdict = new Promise<{ violations: number; checked: number; allowed: number }>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("no verdict event after 5 minutes")), 300_000);
    const id = program.addEventListener("checkVerdict", (ev: any) => {
      if (ev.computation.toBase58() !== computationAccount.toBase58()) return;
      clearTimeout(timer);
      program.removeEventListener(id);
      resolve({ violations: ev.violations, checked: ev.checked, allowed: ev.allowed });
    });
  });

  const queueSig = await program.methods
    .submitRecord(
      computationOffset,
      [0, 1, 2, 3].map((i) => Array.from(ct[i])),
      Array.from(ct[4]),
      Array.from(ct[5]),
      Array.from(publicKey),
      new anchor.BN(deserializeLE(nonce).toString()),
      hex(input.tip),
      hex(input.enc_hash),
      input.n_calls
    )
    .accountsPartial({
      computationAccount,
      clusterAccount: getClusterAccAddress(clusterOffset),
      mxeAccount: getMXEAccAddress(program.programId),
      mempoolAccount: getMempoolAccAddress(clusterOffset),
      executingPool: getExecutingPoolAccAddress(clusterOffset),
      compDefAccount: getCompDefAccAddress(
        program.programId,
        Buffer.from(getCompDefAccOffset("check_record")).readUInt32LE()
      ),
    })
    .rpc({ commitment: "confirmed" });
  console.log("queued     ", queueSig);

  const finalizeSig = await awaitComputationFinalization(
    provider,
    computationOffset,
    program.programId,
    "confirmed"
  );
  console.log("finalized  ", finalizeSig);

  const got = await verdict;
  const want = input.expected;
  console.log("MPC verdict", got);
  console.log("reference  ", want);
  const same =
    got.violations === want.violations && got.checked === want.checked && got.allowed === want.allowed;
  console.log(same ? "MATCH: MPC and the Python reference agree" : "MISMATCH");
  process.exit(same && got.violations === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
