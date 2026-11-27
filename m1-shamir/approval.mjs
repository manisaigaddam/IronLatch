import { createHash, verify } from "node:crypto";

export function digest(bytes) {
  return createHash("sha256").update(bytes).digest();
}

export function approvalMessage(operation) {
  return Buffer.from(JSON.stringify([
    "zcash-m1-approval-smoke-v1",
    operation.appId,
    operation.walletId,
    operation.network,
    operation.operationId,
    operation.recipient,
    operation.amountZats,
    operation.feeZats,
    operation.proposalHash,
    operation.expiresAt,
  ]));
}

export function makeOwnerRelease(scope, ownerKey, loadOwnerShare, clock = Date.now) {
  const consumed = new Set();
  return (operation, approval, candidateProposal) => {
    if (operation.appId !== scope.appId || operation.walletId !== scope.walletId ||
        operation.network !== scope.network) {
      throw new Error("Wallet scope mismatch");
    }
    if (operation.expiresAt <= clock()) throw new Error("Approval expired");
    if (consumed.has(operation.operationId)) throw new Error("Approval already used");
    if (!approval || !verify(null, approvalMessage(operation), ownerKey, approval)) {
      throw new Error("Invalid owner approval");
    }
    if (digest(candidateProposal).toString("hex") !== operation.proposalHash) {
      throw new Error("PCZT bytes differ from the approved proposal");
    }
    consumed.add(operation.operationId);
    return loadOwnerShare();
  };
}
