"""Run on the Nitro parent. The only KMS network path is the enclave's TLS proxy."""

import base64
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import ProxyHandler, Request, build_opener

MAX_FRAME = 2 * 1024 * 1024
PORT = 5001


def credentials():
    opener = build_opener(ProxyHandler({}))
    endpoint = "http://169.254.169.254/latest/"
    token_request = Request(endpoint + "api/token", method="PUT",
                            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    with opener.open(token_request, timeout=3) as response:
        token = response.read().decode("ascii")
    base = endpoint + "meta-data/iam/security-credentials/"
    headers = {"X-aws-ec2-metadata-token": token}
    with opener.open(Request(base, headers=headers), timeout=3) as response:
        role = response.read().decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9+=,.@_-]+", role):
        raise RuntimeError("Nitro EC2 instance role is missing")
    with opener.open(Request(base + role, headers=headers), timeout=3) as response:
        values = json.load(response)
    return {key: values[key] for key in ("AccessKeyId", "SecretAccessKey", "Token")}


def relay(request, debug_test):
    enclaves = json.loads(subprocess.check_output(["nitro-cli", "describe-enclaves"]))
    flags = "DEBUG_MODE" if debug_test else "NONE"
    if debug_test and request["action"] != "enroll":
        raise RuntimeError("debug test accepts only an enrollment attempt")
    candidates = [item for item in enclaves if item["EnclaveName"] == "m1-funded"
                  and item["State"] == "RUNNING" and item["Flags"] == flags]
    if len(candidates) != 1:
        raise RuntimeError("expected one running m1-funded enclave in the requested mode")
    if request["action"] in {"enroll", "sign"}:
        request["credentials"] = credentials()
    frame = json.dumps(request, separators=(",", ":")).encode("ascii") + b"\n"
    if len(frame) > MAX_FRAME:
        raise RuntimeError("signer request too large")
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as connection:
        connection.settimeout(100)
        connection.connect((candidates[0]["EnclaveCID"], PORT))
        connection.sendall(frame)
        with connection.makefile("rb") as stream:
            line = stream.readline(MAX_FRAME + 1)
    if not line.endswith(b"\n") or len(line) > MAX_FRAME:
        raise RuntimeError("empty or oversized reply from the signer")
    sys.stdout.buffer.write(line)


def parent_denial(enrollment):
    config = json.loads(Path("kms.json").read_bytes())
    role = credentials()
    with TemporaryDirectory() as work:
        blob = Path(work) / "key.bin"
        blob.write_bytes(base64.b64decode(enrollment["key"], validate=True))
        env = {**os.environ, "AWS_ACCESS_KEY_ID": role["AccessKeyId"],
               "AWS_SECRET_ACCESS_KEY": role["SecretAccessKey"], "AWS_SESSION_TOKEN": role["Token"]}
        result = subprocess.run(
            ["aws", "kms", "decrypt", "--region", config["region"], "--key-id", config["key_arn"],
             "--ciphertext-blob", f"fileb://{blob}", "--query", "KeyId", "--output", "text"],
            capture_output=True, env=env, timeout=30,
        )
    if result.returncode == 0 or b"AccessDenied" not in result.stderr:
        raise RuntimeError("expected KMS AccessDenied for the Nitro parent")
    print("PASS KMS denied the Nitro parent access to the wallet data key")


if __name__ == "__main__":
    try:
        data = sys.stdin.buffer.read(MAX_FRAME + 1)
        if len(data) > MAX_FRAME:
            raise RuntimeError("signer request too large")
        message = json.loads(data)
        if sys.argv[1:] == ["parent-denial"]:
            parent_denial(message)
        else:
            relay(message, sys.argv[1:] == ["debug-test"])
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
