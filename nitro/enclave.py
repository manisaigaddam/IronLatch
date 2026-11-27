"""Measured signer. AWS credentials, keys and shares are never logged."""

import json
import os
import re
import secrets
import socket
import subprocess
import time
import uuid
from pathlib import Path

from Cryptodome.PublicKey import ECC, RSA
from Cryptodome.Signature import eddsa

from protocol import (PORT, aad, approval_message, b64, binary, combine_entropy, encode,
                      read_frame, seal, sha, split_entropy, unseal, wrap_owner)

ROOT = Path(__file__).resolve().parent
PAYLOAD = ROOT / "payload"


class Rejected(ValueError):
    pass


class Signer:
    def __init__(self, config, keys):
        self.key_arn = config["key_arn"]
        self.region = config["region"]
        self.owner_rsa = RSA.import_key(keys["encrypt"])
        self.owner_sign = eddsa.new(ECC.import_key(keys["approve"]), "rfc8032")
        self.session = secrets.token_hex(32)
        self.consumed = set()

    def kms(self, credentials, action, *arguments):
        command = [str(ROOT / "kmstool_enclave_cli"), action, "--region", self.region,
                   "--proxy-port", "8000", "--key-id", self.key_arn,
                   "--aws-access-key-id", credentials["AccessKeyId"],
                   "--aws-secret-access-key", credentials["SecretAccessKey"],
                   "--aws-session-token", credentials["Token"], *arguments]
        result = subprocess.run(command, capture_output=True, timeout=35,
                                env={**os.environ, "LD_LIBRARY_PATH": str(ROOT / "nsm")})
        if result.returncode:
            raise Rejected("attested KMS operation failed")
        lines = dict(line.split(": ", 1) for line in result.stdout.decode("ascii").splitlines()
                     if line.startswith(("PLAINTEXT: ", "CIPHERTEXT: ")))
        key = binary(lines["PLAINTEXT"])
        if len(key) != 32:
            raise Rejected("KMS returned an invalid data key")
        return key, lines.get("CIPHERTEXT")

    def rust(self, args, data):
        result = subprocess.run(
            [str(PAYLOAD / "loader"), "--library-path", str(PAYLOAD / "lib"),
             str(PAYLOAD / "zcash-devtool"), *args], input=data, capture_output=True, timeout=45,
        )
        if result.returncode or not result.stdout:
            raise Rejected("Rust rejected the account or PCZT")
        return result.stdout

    def enroll(self, credentials):
        wallet = uuid.uuid4().hex
        entropy = secrets.token_bytes(32)
        report = self.rust(["wallet", "derive-address", "-n", "test", "--test-entropy-stdin"], entropy)
        fields = dict(line.split(": ", 1) for line in report.decode("ascii").splitlines() if ": " in line)
        signer_share, owner_share = split_entropy(entropy)
        key, ciphertext = self.kms(credentials, "genkey", "--key-spec", "AES-256")
        if not ciphertext:
            raise Rejected("KMS omitted the encrypted data key")
        owner_box = seal(key, aad(wallet, "owner"), owner_share)
        return {"wallet": wallet, "address": fields["Unified Address"], "fvk": fields["UFVK"],
                "fingerprint": fields["Seed fingerprint"], "key": ciphertext,
                "signer_box": seal(key, aad(wallet, "signer"), signer_share),
                "owner_delivery": wrap_owner(self.owner_rsa, wallet, owner_box)}

    def sign(self, request):
        operation = request["operation"]
        if operation["session"] != self.session:
            raise Rejected("stale enclave session")
        if type(operation["expires"]) is not int or not time.time() < operation["expires"] <= time.time() + 600:
            raise Rejected("approval expired or invalid")
        if operation["id"] in self.consumed:
            raise Rejected("approval already used")
        try:
            self.owner_sign.verify(approval_message(operation), binary(request.get("approval", "")))
        except (ValueError, TypeError) as error:
            raise Rejected("invalid owner approval") from error

        proposal = binary(request["proposal"])
        if not 1 <= len(proposal) <= 1048576 or sha(proposal) != operation["proposal_sha256"]:
            raise Rejected("PCZT bytes differ from approval")
        wallet = operation["wallet"]
        if not re.fullmatch(r"[0-9a-f]{32}", wallet) or not re.fullmatch(r"utest1[a-z0-9]{30,450}", operation["recipient"]):
            raise Rejected("invalid testnet wallet or recipient")
        if type(operation["amount"]) is not int or type(operation["fee"]) is not int or not (
            0 < operation["amount"] <= 1000000 and 0 < operation["fee"] <= 100000
        ):
            raise Rejected("amount or fee exceeds test limits")
        if sha(encode([request["key"], request["signer_box"], request["owner_box"]])) != operation["shares_sha256"]:
            raise Rejected("share envelopes differ from approval")
        if len(self.consumed) >= 128:
            raise Rejected("signer session is full")

        key, _ = self.kms(request["credentials"], "decrypt", "--ciphertext", request["key"],
                          "--encryption-algorithm", "SYMMETRIC_DEFAULT")
        signer_share = unseal(key, aad(wallet, "signer"), request["signer_box"])
        owner_share = unseal(key, aad(wallet, "owner"), request["owner_box"])
        entropy = combine_entropy(signer_share, owner_share)
        signed = self.rust(["pczt", "sign-shared-test", "--recipient", operation["recipient"],
                            "--value", str(operation["amount"]), "--fee", str(operation["fee"])], entropy + proposal)
        self.consumed.add(operation["id"])
        return {"signed": b64(signed), "id": operation["id"]}

    def handle(self, request):
        if request["action"] == "challenge":
            return {"session": self.session}
        if request["action"] == "enroll":
            return self.enroll(request["credentials"])
        if request["action"] == "sign":
            return self.sign(request)
        raise Rejected("unknown operation")


def main():
    signer = Signer(json.loads((ROOT / "kms.json").read_bytes()), json.loads((ROOT / "owner-public.json").read_bytes()))
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as server:
        server.bind((socket.VMADDR_CID_ANY, PORT))
        server.listen(4)
        while True:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(10)
                try:
                    with connection.makefile("rb") as stream:
                        response = signer.handle(read_frame(stream))
                except Rejected as error:
                    response = {"error": str(error)}
                except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
                    response = {"error": "invalid request or signer dependency failed"}
                try:
                    connection.sendall(encode(response) + b"\n")
                except OSError:
                    pass


if __name__ == "__main__":
    main()
