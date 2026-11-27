<p align="center"><img src="logo.png" alt="IronLatch split-shield logo" width="128"></p>

# IronLatch

**An embedded wallet signer for Zcash public testnet.** IronLatch separates the wallet worker that scans and prepares shielded payments from the signer that can spend. The owner approves the exact payment before the signer reconstructs the spending key from two Shamir shares.

The funded AWS lab signed an Ironwood payment inside Nitro. The receiving wallet confirmed **0.001 TAZ in block 4,667,941**. Start with the [six smoke tests](#run-the-smoke-tests), reproduce the [funded Ubuntu flow](#run-the-funded-testnet-flow), or inspect the [Nitro signer](nitro/README.md).

## How it works

1. The view-only wallet scans testnet and creates a partially created Zcash transaction (PCZT).
2. The owner reviews the recipient, amount, and fee. The approval is bound to the wallet and the exact proposal bytes.
3. The signer reconstructs the wallet entropy from two shares and checks the Ironwood payment in Rust. In the AWS lab, KMS releases the data key to the measured enclave, and the owner authorizes the second share.
4. The wallet worker combines the signature and proof, broadcasts the transaction, and checks the receiver's mined receipt.

## What works

- Create a testnet account from disposable entropy, derive its Unified Address and full viewing key, and provision a view-only wallet.
- Split entropy into two shares. Gate the second share on an Ed25519 test-owner approval bound to the app, wallet, network, exact proposal bytes, recipient, amount, fee, and expiry.
- Review the Ironwood PCZT with the viewing key. The Rust signer independently checks the real inputs, output commitments and ciphertext, change ownership, payment amount, and exact fee before signing.
- Prove and combine the signed PCZT, extract it locally, and submit it to public testnet as a separate operator action.

## Evidence

| Check | Result |
| --- | --- |
| Ubuntu smoke tests | Eight passed, including missing shares, wrong owner, expiration, replay, changed proposal bytes, corrupted shares, and Rust account derivation after reconstruction. |
| Separate Ironwood reference spend | Wallet B confirmed 0.001 TAZ in block `4664765`. Txid `8136f178210edcfbe4312b330e59eba6ed3d990d49ea094787b67db099898ee2`. |
| Funded two-share spend on Ubuntu | Wallet B confirmed 0.001 TAZ in block `4667637`. Txid `c3164cbe234d62baaf6e901c6de19eba51d9b306d8b6cd289a17984665c3f195`. The reviewed fee was 25,000 zatoshis. |
| Encrypted recovery on Ubuntu | A clean restore recovered the funded address and balance. The restored wallet's 0.001 TAZ spend was mined in block `4667710`. Wrong recovery identity, changed ciphertext, wrong network, and wrong wallet identity were rejected. |
| Funded Nitro lab spend | The measured enclave signed a funded 0.001 TAZ Ironwood payment. Wallet B confirmed it in block `4667941`. Txid `a230c5445150042cd73a1b347189e25a07f3e8baa9854725a8448e142bf248e3`. |
| Nitro authorization and KMS audit | The funded lab rejected missing approval, changed proposal bytes, and replay within and across enclave sessions. CloudTrail matched successful enrollment and signing calls to the funded image measurement. Direct parent decrypt and debug enrollment were explicitly denied. |

The standalone Ubuntu flow below reproduces owner-approved signing. The [Nitro code and deployment notes](nitro/README.md) describe the measured signer used in the AWS test.

## Run the smoke tests

Use Ubuntu with Node.js 22 or newer and npm. Run from the repository root.

```bash
cd m1-shamir
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

The standalone run executes six tests with disposable data. To include both integration checks, set `M1_DEVTOOL` to the patched binary and `M1_PCZT_FILE` to a saved unsigned Ironwood PCZT, then run `npm test` again in `m1-shamir/`.

## Run the funded testnet flow

Use Ubuntu with Git, a current stable Rust toolchain, Cargo, and native build tools. The lab uses the public `zecrocks` testnet light-wallet endpoint.

### 1. Build the pinned devtool

Run from the submission repository. The example uses a dedicated checkout under your home directory.

```bash
submission=$(pwd)
git clone --no-checkout https://github.com/zcash/zcash-devtool.git "$HOME/zcash-devtool-ironwood" &&
  (
    set -e
    cd "$HOME/zcash-devtool-ironwood"
    git checkout --detach 9311181c2f5f1822775872f483e40bb0161e56bb
    git apply "$submission/patches/m1-ironwood-sign.patch"
    git apply "$submission/patches/m1-rust-handoff.patch"
    git apply "$submission/patches/m1-funded-sign.patch"
    git apply "$submission/patches/m1-fee-review.patch"
    cargo build --locked --release
  )
```

### 2. Create two testnet accounts and fund the sender

The recipient uses the reference devtool. If the recipient already exists at this location, keep its files and skip its initialization. Press Enter at the mnemonic prompt to generate a fresh recipient.

```bash
tool="$HOME/zcash-devtool-ironwood/target/release/zcash-devtool"
run="$HOME/zcash-m0"
umask 077
mkdir -p "$run/m0-wallet-b-fresh"
"$tool" wallet -w "$run/m0-wallet-b-fresh/wallet" init \
  --name WalletB -i "$run/m0-wallet-b-fresh/dev-key.txt" -n test -s zecrocks
```

From the repository's `m1-shamir/` directory, run `node funded.mjs enroll`. Fund the printed `utest1…` address with 0.01 TAZ from an existing testnet wallet. Wait until the new view-only wallet shows spendable Ironwood funds.

```bash
view="$HOME/zcash-m0/m1-shared-wallet/view"
"$tool" wallet -w "$view" sync -s zecrocks &&
  "$tool" wallet -w "$view" balance
```

### 3. Approve, sign, and verify

From `m1-shamir/`, run `node funded.mjs sign`. Review the 0.001 TAZ payment and the fee printed by the signer. Type `yes` to approve local signing. The runner prints the extracted txid and the combined PCZT path.

Paste that path when prompted to submit the agreed payment once, then sync Wallet B after mining and look for the same txid and amount.

```bash
tool="$HOME/zcash-devtool-ironwood/target/release/zcash-devtool"
view="$HOME/zcash-m0/m1-shared-wallet/view"
b="$HOME/zcash-m0/m0-wallet-b-fresh/wallet"
read -erp 'Verified PCZT path: ' combined
if test -s "$combined" && test -s "$(dirname "$combined")/extracted.txid"; then
  "$tool" pczt -w "$view" send -s zecrocks < "$combined"
fi
```

```bash
"$tool" wallet -w "$b" sync -s zecrocks &&
  "$tool" wallet -w "$b" list-tx
```

## Prototype scope

The standalone Ubuntu harness stores its disposable shares and test owner key under the same Unix account. The funded Nitro lab kept key reconstruction and signing inside the enclave and used an owner approval key on Ubuntu. Its test EC2 role could administer the KMS key policy. A hosted release still needs separate KMS administration, owner-side verification of enrollment and recovery, and durable operation state. The next product step is a hosted wallet sandbox and a wallet API for dApps.

## License and attribution

Project-owned code is MIT licensed. The patches target Zcash's upstream devtool and retain its upstream licensing. The initial Ironwood signing adaptation follows [devtool PR #238](https://github.com/zcash/zcash-devtool/pull/238). The unvendored `shamir-secret-sharing` dependency is Apache-2.0. [Devtool license](https://github.com/zcash/zcash-devtool?tab=readme-ov-file#license) · [Shamir library and audits](https://github.com/privy-io/shamir-secret-sharing) · [PCZT specification](https://zips.z.cash/zip-0374)
