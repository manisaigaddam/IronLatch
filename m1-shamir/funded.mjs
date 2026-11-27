import { spawnSync } from "node:child_process";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomFillSync,
  randomUUID,
  sign,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { combine, split } from "shamir-secret-sharing";
import { approvalMessage, digest, makeOwnerRelease } from "./approval.mjs";

// Disposable Ubuntu lab. The same Unix user can read both test share files.
process.umask(0o077);
const home = homedir();
const tool = process.env.M1_DEVTOOL ??
  join(home, "zcash-devtool-ironwood", "target", "release", "zcash-devtool");
const root = join(home, "zcash-m0");
const testWallet = join(root, "m1-shared-wallet");
const walletB = join(root, "m0-wallet-b-fresh", "wallet");
const amountZats = 100_000;

function callDevtool(args, input) {
  const result = spawnSync(tool, args, { input, maxBuffer: 8 * 1024 * 1024, timeout: 300_000 });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const error = result.stderr?.toString("utf8").trim();
    throw new Error(`devtool ${args[0]} failed (${result.signal ?? result.status}): ${error}`);
  }
  return result.stdout;
}

function field(report, expression, label) {
  const match = report.match(expression);
  if (!match) throw new Error(`Missing ${label} from devtool`);
  return match[1];
}

function save(path, data) {
  writeFileSync(path, data, { mode: 0o600, flag: "wx" });
}

function readShare(path) {
  const bytes = readFileSync(path);
  const share = new Uint8Array(bytes);
  bytes.fill(0);
  if (share.length !== 33) throw new Error("Invalid test share length");
  return share;
}

async function enroll() {
  const lab = testWallet;
  const manifest = join(lab, "wallet.json");
  if (existsSync(manifest)) {
    const settings = JSON.parse(readFileSync(manifest, "utf8"));
    console.log(`Lab folder: ${lab}\nReceive address: ${settings.address}`);
    return;
  }
  mkdirSync(lab, { mode: 0o700 });
  const view = join(lab, "view");
  const entropy = randomFillSync(new Uint8Array(32));
  const expectedDigest = digest(entropy).toString("hex");
  let shares;
  try {
    const report = callDevtool(
      ["wallet", "derive-address", "-n", "test", "--test-entropy-stdin"], entropy,
    ).toString("utf8");
    const address = field(report, /^Unified Address: (utest1[a-z0-9]+)$/m, "testnet receive address");
    const fvk = field(report, /^UFVK: (uviewtest1[a-z0-9]+)$/m, "testnet full viewing key");
    const fingerprint = field(report, /^Seed fingerprint: ([a-f0-9]{64})$/m, "seed fingerprint");
    shares = await split(entropy, 2, 2);
    entropy.fill(0);
    const owner = generateKeyPairSync("ed25519");
    const ownerPrivateKey = owner.privateKey.export({ format: "der", type: "pkcs8" });
    try {
      save(join(lab, "owner.key"), ownerPrivateKey);
    } finally {
      ownerPrivateKey.fill(0);
    }
    save(join(lab, "signer.share"), shares[0]);
    save(join(lab, "owner.share"), shares[1]);
    callDevtool([
      "wallet", "-w", view, "init-fvk", "--name", "M1SharedTestnet",
      "--fvk", fvk, "--seed-fingerprint", fingerprint, "--hd-account-index", "0", "-s", "zecrocks",
    ]);
    save(manifest, JSON.stringify({
      appId: "m1-funded-test",
      walletId: randomUUID(),
      network: "testnet",
      address,
      expectedDigest,
      ownerPublicKey: owner.publicKey.export({ format: "pem", type: "spki" }),
    }, null, 2));
    console.log(`Lab folder: ${lab}\nReceive address: ${address}`);
  } finally {
    entropy.fill(0);
    shares?.forEach((share) => share.fill(0));
  }
}

async function confirmPayment(recipient, feeZats) {
  if (!process.stdin.isTTY) throw new Error("Open an interactive Ubuntu SSH session to approve");
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const taz = (feeZats / 100_000_000).toFixed(8);
    console.log(`Send 0.001 TAZ to Wallet B. Fee: ${taz} TAZ (${feeZats} zatoshis).\nReceive address: ${recipient}`);
    return (await prompt.question("Type yes to approve local signing: ")).trim() === "yes";
  } finally {
    prompt.close();
  }
}

async function signPayment(lab) {
  const settings = JSON.parse(readFileSync(join(lab, "wallet.json"), "utf8"));
  if (settings.appId !== "m1-funded-test" || settings.network !== "testnet") {
    throw new Error("Expected a wallet created by this testnet lab");
  }
  const view = join(lab, "view");
  const output = callDevtool(["wallet", "-w", walletB, "list-addresses"]).toString("utf8");
  const recipient = field(output, /^\s*Default Address: (utest1[a-z0-9]+)$/m, "Wallet B address");
  if (recipient === settings.address) throw new Error("Choose an independent Wallet B");

  console.log("Syncing the new view-only wallet. This can take a moment.");
  callDevtool(["wallet", "-w", view, "sync", "-s", "zecrocks"]);
  const proposal = callDevtool([
    "pczt", "-w", view, "create", "--address", recipient, "--value", String(amountZats),
  ]);
  const accounts = callDevtool(["wallet", "-w", view, "list-accounts"]).toString("utf8");
  const fvk = field(accounts, /^\s*UFVK: (uviewtest1[a-z0-9]+)$/m, "lab wallet viewing key");
  const paymentArgs = ["pczt", "sign-shared-test", "--recipient", recipient, "--value", String(amountZats)];
  const feeQuote = callDevtool([...paymentArgs, "--review-fvk", fvk], proposal).toString("utf8").trim();
  const feeZats = Number(feeQuote);
  if (!/^[0-9]+$/.test(feeQuote) || !Number.isSafeInteger(feeZats)) {
    throw new Error("Rust review did not return a valid fee");
  }
  const operation = {
    appId: settings.appId,
    walletId: settings.walletId,
    network: settings.network,
    operationId: randomUUID(),
    recipient,
    amountZats,
    feeZats,
    proposalHash: digest(proposal).toString("hex"),
    expiresAt: Date.now() + 120_000,
  };
  if (!await confirmPayment(recipient, feeZats)) {
    console.log("Signing cancelled.");
    return;
  }

  const privateKey = readFileSync(join(lab, "owner.key"));
  let approval;
  try {
    const owner = createPrivateKey({ key: privateKey, format: "der", type: "pkcs8" });
    approval = sign(null, approvalMessage(operation), owner);
  } finally {
    privateKey.fill(0);
  }
  const ownerRelease = makeOwnerRelease(
    settings,
    createPublicKey(settings.ownerPublicKey),
    () => readShare(join(lab, "owner.share")),
  );
  const signerShare = readShare(join(lab, "signer.share"));
  let ownerShare;
  let entropy;
  let request;
  let signed;
  try {
    ownerShare = ownerRelease(operation, approval, proposal);
    entropy = await combine([signerShare, ownerShare]);
    if (!timingSafeEqual(digest(entropy), Buffer.from(settings.expectedDigest, "hex"))) {
      throw new Error("Reconstructed entropy does not match the enrolled wallet");
    }
    request = Buffer.concat([entropy, proposal]);
    signed = callDevtool([...paymentArgs, "--fee", String(feeZats)], request);
  } finally {
    signerShare.fill(0);
    ownerShare?.fill(0);
    entropy?.fill(0);
    request?.fill(0);
  }

  console.log("Rust verified the payment and signed it. Creating the Ironwood proof.");
  const work = mkdtempSync(join(lab, "operation-"));
  const signedFile = join(work, "signed.pczt");
  const provedFile = join(work, "proven.pczt");
  save(signedFile, signed);
  save(provedFile, callDevtool(["pczt", "-w", view, "prove"], proposal));
  const combined = callDevtool(["pczt", "combine", "-i", signedFile, "-i", provedFile]);
  const txid = callDevtool(["pczt", "extract"], combined).toString("utf8").trim();
  if (!/^[a-f0-9]{64}$/.test(txid)) throw new Error("Local extraction did not return a txid");
  save(join(work, "combined.pczt"), combined);
  save(join(work, "extracted.txid"), `${txid}\n`);
  console.log(`Extracted txid: ${txid}\nVerified PCZT: ${join(work, "combined.pczt")}`);
}

try {
  const [, , command, folder] = process.argv;
  if (command === "enroll" && !folder) {
    await enroll();
  } else if (command === "sign") {
    await signPayment(folder ? resolve(folder) : testWallet);
  } else {
    throw new Error("Usage: node funded.mjs enroll | node funded.mjs sign [lab-folder]");
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
