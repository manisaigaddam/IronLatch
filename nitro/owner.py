"""Run on Ubuntu. Holds owner credentials and a view-only testnet wallet."""

import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

from Cryptodome.PublicKey import ECC, RSA
from Cryptodome.Signature import eddsa

from protocol import approval_message, b64, binary, encode, sha, unwrap_owner

LAB = Path.home() / "m1-nitro-funded"
STATE = LAB / "wallet.json"
VIEW = LAB / "view"
WORK = LAB / "payment"
WALLET_ROOT = Path.home() / "zcash-m0"
WALLET_B = WALLET_ROOT / "m0-wallet-b-fresh" / "wallet"
TOOL = Path.home() / "zcash-devtool-ironwood" / "target" / "release" / "zcash-devtool"
AMOUNT = 100000


def save(path, data):
    with path.open("xb") as file:
        file.write(data)


def read(path):
    return json.loads(path.read_bytes())


def rust(*args, data=None, stream=False):
    return subprocess.run([str(TOOL), *map(str, args)], input=data,
                          stdout=None if stream else subprocess.PIPE, check=True).stdout


def field(report, pattern):
    match = re.search(pattern, report.decode("utf-8"), re.MULTILINE)
    if match is None:
        raise ValueError("expected wallet detail missing from devtool output")
    return match[1]


def init():
    rsa_file = LAB / "owner-rsa.pem"
    sign_file = LAB / "owner-approval.pem"
    if not rsa_file.exists():
        save(rsa_file, RSA.generate(3072).export_key())
    if not sign_file.exists():
        save(sign_file, ECC.generate(curve="Ed25519").export_key(format="PEM").encode("ascii"))
    public = {"encrypt": RSA.import_key(rsa_file.read_bytes()).public_key().export_key().decode("ascii"),
              "approve": ECC.import_key(sign_file.read_bytes()).public_key().export_key(format="PEM")}
    (LAB / "owner-public.json").write_bytes(encode(public))
    print("Owner keys ready on Ubuntu")


def import_wallet():
    if STATE.exists():
        raise ValueError("this lab already has a wallet")
    enrollment = json.load(sys.stdin)
    for name, pattern in (("wallet", r"[0-9a-f]{32}"), ("address", r"utest1[a-z0-9]+"),
                          ("fvk", r"uviewtest1[a-z0-9]+"), ("fingerprint", r"[0-9a-f]{64}")):
        if not re.fullmatch(pattern, enrollment[name]):
            raise ValueError(f"invalid enrollment {name}")
    owner = RSA.import_key((LAB / "owner-rsa.pem").read_bytes())
    unwrap_owner(owner, enrollment["wallet"], enrollment["owner_delivery"])
    save(STATE, encode(enrollment))
    open_view(enrollment)
    print(f"Fresh Nitro testnet receive address: {enrollment['address']}")


def open_view(enrollment):
    if not VIEW.exists():
        rust("wallet", "-w", VIEW, "init-fvk", "--name", "NitroFundedTestnet", "--fvk", enrollment["fvk"],
             "--seed-fingerprint", enrollment["fingerprint"], "--hd-account-index", "0", "-s", "zecrocks")
    address = field(rust("wallet", "-w", VIEW, "list-addresses"), r"^\s*Default Address: (utest1[a-z0-9]+)$")
    if address != enrollment["address"]:
        raise ValueError("view-only address differs from the enrolled address")


def fund():
    enrollment = read(STATE)
    open_view(enrollment)
    if input(f"Fund {enrollment['address']} with 0.01 TAZ from Wallet A? Type yes: ") != "yes":
        return
    sender = WALLET_ROOT / "wallet"
    rust("wallet", "-w", sender, "sync", "-s", "zecrocks", stream=True)
    rust("wallet", "-w", sender, "send", "-i", WALLET_ROOT / "keys" / "dev-key.txt", "-s", "zecrocks",
         "--address", enrollment["address"], "--value", 1000000, stream=True)


def balance():
    open_view(read(STATE))
    rust("wallet", "-w", VIEW, "sync", "-s", "zecrocks", stream=True)
    rust("wallet", "-w", VIEW, "balance", stream=True)


def prepare():
    if WORK.exists():
        raise ValueError("a payment is already saved in this lab")
    enrollment = read(STATE)
    session = read(LAB / "challenge.json")["session"]
    if not re.fullmatch(r"[0-9a-f]{64}", session):
        raise ValueError("invalid enclave challenge")
    open_view(enrollment)
    rust("wallet", "-w", VIEW, "sync", "-s", "zecrocks", stream=True)
    recipient = field(rust("wallet", "-w", WALLET_B, "list-addresses"), r"^\s*Default Address: (utest1[a-z0-9]+)$")
    if recipient == enrollment["address"]:
        raise ValueError("Wallet B must be independent")
    proposal = rust("pczt", "-w", VIEW, "create", "--address", recipient, "--value", AMOUNT)
    fee = int(rust("pczt", "sign-shared-test", "--recipient", recipient, "--value", AMOUNT,
                   "--review-fvk", enrollment["fvk"], data=proposal))
    if not 0 < fee <= 100000:
        raise ValueError("fee exceeds the test limit")
    print(f"Wallet B {recipient}\nAmount {AMOUNT} zatoshis\nFee {fee} zatoshis\nPCZT SHA-256 {sha(proposal)}")
    if input("Type yes to approve this exact Nitro payment: ") != "yes":
        return
    proof = rust("pczt", "-w", VIEW, "prove", data=proposal)
    renew_approval(proposal, recipient, fee, enrollment, session)
    save(WORK / "proven.pczt", proof)
    print("Approved payment saved. Run the signer relay from PowerShell.")


def renew_approval(proposal, recipient, fee, enrollment, session):
    rsa = RSA.import_key((LAB / "owner-rsa.pem").read_bytes())
    owner_box = unwrap_owner(rsa, enrollment["wallet"], enrollment["owner_delivery"])
    boxes = [enrollment["key"], enrollment["signer_box"], owner_box]
    operation = {"id": uuid.uuid4().hex, "wallet": enrollment["wallet"], "session": session,
                 "recipient": recipient, "amount": AMOUNT, "fee": fee, "expires": int(time.time()) + 540,
                 "proposal_sha256": sha(proposal), "shares_sha256": sha(encode(boxes))}
    owner = eddsa.new(ECC.import_key((LAB / "owner-approval.pem").read_bytes()), "rfc8032")
    signature = owner.sign(approval_message(operation))
    WORK.mkdir(mode=0o700)
    save(WORK / "request.json", encode({"action": "sign", "operation": operation, "approval": b64(signature),
                                      "proposal": b64(proposal), "key": boxes[0], "signer_box": boxes[1], "owner_box": boxes[2]}))


def finish(retry=False):
    signed_path = WORK / "signed.pczt"
    if not retry:
        signed = json.load(sys.stdin)
        if signed["id"] != read(WORK / "request.json")["operation"]["id"]:
            raise ValueError("received a different operation")
        signed_bytes = binary(signed["signed"])
        if signed_path.exists() and signed_path.read_bytes() != signed_bytes:
            raise ValueError("a different signed PCZT is already stored")
        if not signed_path.exists():
            save(signed_path, signed_bytes)
    combined = rust("pczt", "combine", "-i", signed_path, "-i", WORK / "proven.pczt")
    txid = rust("pczt", "extract", data=combined).decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", txid):
        raise ValueError("extract did not return a transaction ID")
    (WORK / "combined.pczt").write_bytes(combined)
    (WORK / "extracted.txid").write_text(txid + "\n", encoding="ascii")
    print(f"Extracted testnet txid: {txid}")


def send():
    txid = (WORK / "extracted.txid").read_text().strip()
    if input(f"Broadcast the signed testnet payment {txid}? Type yes: ") == "yes":
        rust("pczt", "-w", VIEW, "send", "-s", "zecrocks", data=(WORK / "combined.pczt").read_bytes(), stream=True)


def receipt():
    txid = (WORK / "extracted.txid").read_text().strip()
    rust("wallet", "-w", WALLET_B, "sync", "-s", "zecrocks", stream=True)
    report = rust("wallet", "-w", WALLET_B, "list-tx").decode("utf-8")
    for i, line in enumerate(report.splitlines()):
        if txid in line:
            print("\n".join(report.splitlines()[i:i + 7]))
            return
    print(f"Wallet B has not seen {txid} yet")


if __name__ == "__main__":
    os.umask(0o077)
    actions = {"init": init, "import": import_wallet, "fund": fund, "balance": balance,
               "prepare": prepare, "finish": finish, "retry-finish": lambda: finish(retry=True),
               "send": send, "receipt": receipt}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        sys.exit(f"Usage: owner.py {' | '.join(actions)}")
    try:
        actions[sys.argv[1]]()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
