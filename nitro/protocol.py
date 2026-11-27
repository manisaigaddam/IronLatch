"""Encoding and cryptographic envelopes for the funded testnet signer."""

import base64
import hashlib
import json
import secrets

from Cryptodome.Cipher import AES, PKCS1_OAEP
from Cryptodome.Hash import SHA256
from Cryptodome.Protocol.SecretSharing import Shamir

DOMAIN = "zcash-nitro-funded-testnet-v1"
MAX_FRAME = 2 * 1024 * 1024
PORT = 5001


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def read_frame(stream):
    line = stream.readline(MAX_FRAME + 1)
    if not line.endswith(b"\n") or len(line) > MAX_FRAME:
        raise ValueError("missing or oversized request")
    return json.loads(line)


def b64(value):
    return base64.b64encode(value).decode("ascii")


def binary(value):
    return base64.b64decode(value, validate=True)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def aad(wallet, role):
    return encode([DOMAIN, wallet, role])


def seal(key, associated_data, plaintext):
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(associated_data)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return b64(nonce + tag + ciphertext)


def unseal(key, associated_data, envelope):
    blob = binary(envelope)
    if len(blob) < 29:
        raise ValueError("invalid share envelope")
    cipher = AES.new(key, AES.MODE_GCM, nonce=blob[:12])
    cipher.update(associated_data)
    return cipher.decrypt_and_verify(blob[28:], blob[12:28])


def wrap_owner(public_key, wallet, owner_box):
    key = secrets.token_bytes(32)
    wrapped = PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(key)
    return {"key": b64(wrapped), "box": seal(key, aad(wallet, "delivery"), owner_box.encode("ascii"))}


def unwrap_owner(private_key, wallet, delivery):
    key = PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(binary(delivery["key"]))
    return unseal(key, aad(wallet, "delivery"), delivery["box"]).decode("ascii")


def split_entropy(entropy):
    left, right = Shamir.split(2, 2, entropy[:16]), Shamir.split(2, 2, entropy[16:])
    return tuple(a + b for (_, a), (_, b) in zip(left, right, strict=True))


def combine_entropy(signer, owner):
    if len(signer) != 32 or len(owner) != 32:
        raise ValueError("invalid share length")
    return Shamir.combine([(1, signer[:16]), (2, owner[:16])]) + Shamir.combine([(1, signer[16:]), (2, owner[16:])])


def approval_message(operation):
    return encode([DOMAIN, "approve-payment", operation])
