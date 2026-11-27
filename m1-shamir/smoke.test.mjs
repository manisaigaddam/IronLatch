import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  generateKeyPairSync, randomBytes, randomFillSync, randomUUID, sign, timingSafeEqual,
} from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { combine, split } from "shamir-secret-sharing";
import { approvalMessage, digest, makeOwnerRelease } from "./approval.mjs";

// Local harness with disposable keys and shares. An optional PCZT is read-only.
async function fixture(proposal = randomBytes(32), deriveAccount) {
  const now = Date.now();
  const scope = { appId: "smoke-app", walletId: randomUUID(), network: "testnet" };
  const owner = generateKeyPairSync("ed25519");
  const entropy = randomFillSync(new Uint8Array(32));
  const expectedDigest = digest(entropy);
  let enrolledAccount;
  let shares;
  try {
    enrolledAccount = deriveAccount?.(entropy);
    shares = await split(entropy, 2, 2);
  } finally {
    entropy.fill(0);
  }
  const [signerShare, ownerShare] = shares;

  const releaseOwnerShare = makeOwnerRelease(scope, owner.publicKey, () => ownerShare, () => now);
  const operation = {
    ...scope,
    operationId: randomUUID(),
    recipient: "dummy-recipient",
    amountZats: 100_000,
    feeZats: 10_000,
    proposalHash: digest(proposal).toString("hex"),
    expiresAt: now + 60_000,
  };
  const approve = (request) => sign(null, approvalMessage(request), owner.privateKey);

  async function reconstruct(request, approval, heldShare, candidateProposal = proposal) {
    if (!heldShare) throw new Error("Signer share required");
    const ownerApprovedShare = releaseOwnerShare(request, approval, candidateProposal);
    const reconstructed = await combine([heldShare, ownerApprovedShare]);
    try {
      if (!timingSafeEqual(digest(reconstructed), expectedDigest)) {
        throw new Error("Reconstructed entropy mismatch");
      }
      if (deriveAccount) {
        assert.ok(deriveAccount(reconstructed) === enrolledAccount,
          "Rust derived a different testnet account");
      }
    } finally {
      reconstructed.fill(0);
    }
  }

  return { operation, approve, reconstruct, signerShare };
}

test("two shares and approval reconstruct the enrolled entropy once", async () => {
  const { operation, approve, reconstruct, signerShare } = await fixture();
  const approval = approve(operation);
  await reconstruct(operation, approval, signerShare);
  await assert.rejects(reconstruct(operation, approval, signerShare), /already used/);
});

test("either missing share blocks reconstruction", async () => {
  const { operation, approve, reconstruct, signerShare } = await fixture();
  await assert.rejects(reconstruct(operation, approve(operation)), /Signer share required/);
  await assert.rejects(reconstruct(operation, undefined, signerShare), /Invalid owner approval/);
});

test("approval from a different owner is rejected", async () => {
  const { operation, reconstruct, signerShare } = await fixture();
  const other = generateKeyPairSync("ed25519");
  const approval = sign(null, approvalMessage(operation), other.privateKey);
  await assert.rejects(reconstruct(operation, approval, signerShare), /Invalid owner approval/);
});

test("expiry and scope are enforced even with a valid signature", async () => {
  const { operation, approve, reconstruct, signerShare } = await fixture();
  const expired = { ...operation, expiresAt: 0 };
  const wrongWallet = { ...operation, walletId: randomUUID() };
  await assert.rejects(reconstruct(expired, approve(expired), signerShare), /Approval expired/);
  await assert.rejects(reconstruct(wrongWallet, approve(wrongWallet), signerShare), /scope mismatch/);
});

test("approval binds the recipient, amount, fee, and exact proposal", async () => {
  const { operation, approve, reconstruct, signerShare } = await fixture();
  const approval = approve(operation);
  for (const change of [
    { recipient: "different-recipient" },
    { amountZats: operation.amountZats + 1 },
    { feeZats: operation.feeZats + 1 },
    { proposalHash: digest(randomBytes(32)).toString("hex") },
  ]) {
    await assert.rejects(reconstruct({ ...operation, ...change }, approval, signerShare), /Invalid owner approval/);
  }
});

test("corrupted share fails the reconstruction integrity check", async () => {
  const { operation, approve, reconstruct, signerShare } = await fixture();
  const corrupted = signerShare.slice();
  corrupted[0] ^= 1;
  await assert.rejects(reconstruct(operation, approve(operation), corrupted), /Reconstructed entropy mismatch/);
});

if (process.env.M1_PCZT_FILE) {
  test("approval releases the second share only for the exact saved PCZT bytes", async () => {
    const pczt = await readFile(process.env.M1_PCZT_FILE);
    assert.ok(pczt.length > 8 && pczt.toString("ascii", 0, 4) === "PCZT",
      "Expected a binary PCZT with an 8-byte header");
    assert.equal(pczt.readUInt32LE(4), 2, "Expected PCZT format v2 for the Ironwood fixture");

    const { operation, approve, reconstruct, signerShare } = await fixture(pczt);
    const approval = approve(operation);
    const modified = Buffer.from(pczt);
    modified[8] ^= 1;
    await assert.rejects(
      reconstruct(operation, approval, signerShare, modified),
      /PCZT bytes differ from the approved proposal/,
    );
    await reconstruct(operation, approval, signerShare, pczt);
  });
}

if (process.env.M1_DEVTOOL) {
  test("owner-approved reconstruction reproduces the testnet account in Rust", async () => {
    const pcztPath = process.env.M1_PCZT_FILE;
    assert.ok(pcztPath, "Set M1_PCZT_FILE to the saved Ironwood proposal");
    const proposal = await readFile(pcztPath);

    function deriveAccount(entropy) {
      const output = execFileSync(
        process.env.M1_DEVTOOL,
        ["wallet", "derive-address", "-n", "test", "--test-entropy-stdin"],
        { input: entropy, encoding: "utf8", timeout: 10_000 },
      );
      assert.ok(/^Unified Address: utest1[a-z0-9]+$/m.test(output), "Expected a testnet unified address");
      assert.ok(/^UFVK: uviewtest1[a-z0-9]+$/m.test(output), "Expected a testnet full viewing key");
      assert.ok(/^Seed fingerprint: [a-f0-9]{64}$/m.test(output), "Expected a seed fingerprint");
      return output;
    }

    const { operation, approve, reconstruct, signerShare } = await fixture(proposal, deriveAccount);
    await reconstruct(operation, approve(operation), signerShare, proposal);
  });
}
