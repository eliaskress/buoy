import { createSign } from "node:crypto";

export function signRelease(manifest, privateKey) {
  return createSign("RSA-SHA256").update(manifest).sign(privateKey);
}
