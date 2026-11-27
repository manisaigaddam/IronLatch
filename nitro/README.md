# IronLatch on AWS Nitro

The funded testnet lab used the signer in this directory. Wallet B received **0.001 TAZ** in block **4,667,941**, txid `a230c5445150042cd73a1b347189e25a07f3e8baa9854725a8448e142bf248e3`. Start with the [Ubuntu harness](../README.md#run-the-smoke-tests) to exercise the approvals without AWS.

| File | Runs on | Role |
| --- | --- | --- |
| `enclave.py` | Nitro enclave | Derives accounts, releases a data key through attested KMS, verifies the owner approval, and signs the exact Ironwood PCZT. |
| `relay.py` | Nitro EC2 parent | Passes messages over vsock and supplies short-lived instance credentials for KMS. |
| `owner.py` | Ubuntu wallet worker | Creates owner keys, opens the view-only wallet, prepares and proves the payment, records approval, and broadcasts. |
| `protocol.py` | Ubuntu and enclave | Encodes approvals, splits entropy, and seals or opens the share envelopes. |

## Prepare the two hosts

1. On Ubuntu x86-64, [build the pinned devtool and create Wallet B](../README.md#run-the-funded-testnet-flow). Install `python3-pycryptodome` for the Nitro owner utility. Create `~/m1-nitro-funded` with mode `0700`, copy `owner.py` and `protocol.py` into it, then run `python3 ~/m1-nitro-funded/owner.py init`. The two owner private keys stay on Ubuntu.
2. On Ubuntu, run `bash nitro/package-ubuntu.sh` from the repository root. Transfer `~/m1-nitro-smoke-payload.tar.gz` and `~/m1-nitro-funded/owner-public.json` to the Nitro EC2 parent. Use a private transfer you control. The archive contains the compiled Rust binary and its Linux runtime libraries.
3. On the x86-64 Nitro-enabled EC2 parent, set up Docker, `jq`, Nitro CLI, and the AWS Nitro Enclaves SDK for C. Use a separate EC2 runtime role for KMS use and a trusted operator for key administration. The funded lab used **2 vCPUs and 1,536 MiB** in the enclave. [Nitro CLI setup](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-cli-install.html) · [AWS KMS enclave tool](https://github.com/aws/aws-nitro-enclaves-sdk-c/blob/main/bin/kmstool-enclave-cli/README.md)
4. On Nitro, place this directory's files, the archive, and `owner-public.json` in `~/m1-nitro-funded`. Extract the archive there to create `payload/`. Build the AWS SDK's `kmstool-enclave-cli` target under the image tag `m1-kmstool-enclave-cli:local`.

```bash
git clone https://github.com/aws/aws-nitro-enclaves-sdk-c.git "$HOME/aws-nitro-enclaves-sdk-c"
sdk="$HOME/aws-nitro-enclaves-sdk-c"
docker build -f "$sdk/containers/Dockerfile.al2" --target kmstool-enclave-cli \
  -t m1-kmstool-enclave-cli:local "$sdk"
```

## Build the measured signer and authorize KMS

Create a symmetric test key in the Nitro instance's region. From `~/m1-nitro-funded` on the Nitro parent, run the following block and enter that ARN.

```bash
read -rp 'Test KMS key ARN: ' key_arn
region=$(cut -d: -f4 <<< "$key_arn")
jq -n --arg key "$key_arn" --arg region "$region" '{key_arn:$key,region:$region}' > kms.json
docker build -t ironlatch-nitro:local .
nitro-cli build-enclave --docker-uri ironlatch-nitro:local --output-file funded.eif
nitro-cli describe-eif --eif-path funded.eif | jq -er '.Measurements.PCR0'
```

On the test key policy, grant the Nitro runtime role `kms:GenerateDataKey` and `kms:Decrypt` only when `kms:RecipientAttestation:ImageSha384` matches that PCR0. Preserve the separate operator's administrative access. Deny unmeasured decryption and re-encryption from the test key. Run the regional KMS vsock proxy on the parent at port `8000`, then launch `funded.eif` in normal mode. [AWS KMS conditions](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-nitro-enclave.html) · [AWS KMS proxy setup](https://docs.aws.amazon.com/enclaves/latest/user/connect-enclave-kms.html)

```bash
nitro-cli run-enclave --enclave-name m1-funded --eif-path funded.eif --cpu-count 2 --memory 1536
```

## Exercise the payment

Through a trusted terminal with SSH access to each host, send `{"action":"enroll"}` to `python3 relay.py` on Nitro and pipe its JSON response to `python3 owner.py import` on Ubuntu. Send the same enrollment response to `python3 relay.py parent-denial` on Nitro before funding. It expects direct `kms:Decrypt` to fail.

1. Fund the printed testnet receive address with 0.01 TAZ. On Ubuntu, run `python3 owner.py balance` from `~/m1-nitro-funded` until the deposit is spendable.
2. Send `{"action":"challenge"}` to the Nitro relay and put the JSON response in Ubuntu's `~/m1-nitro-funded/challenge.json`. Run `python3 owner.py prepare` on Ubuntu and review the recipient, amount, and fee. The approved request is saved to `~/m1-nitro-funded/payment/request.json`.
3. Feed that exact request to the Nitro relay. Pipe its JSON result to `python3 owner.py finish` on Ubuntu. Ubuntu combines and extracts the signed transaction, then prints its txid.
4. Run `python3 owner.py send` on Ubuntu once and check `python3 owner.py receipt` for the mined txid. Repeat the same signing request to check rejection. A fresh enclave session rejects the old challenge after restart.

The lab rejected missing owner approval, changed proposal bytes, and replay within and across enclave sessions. Both successful KMS calls matched the funded image PCR0 in CloudTrail. Direct parent decrypt and the debug enclave enrollment attempt received explicit policy denials. Owner-side attestation of enrollment and production recovery remain part of hosted qualification.
