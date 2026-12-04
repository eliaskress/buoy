import { createHash, randomUUID } from "node:crypto";
import { validateCbom } from "./validate-cbom.mjs";
import { RequestError } from "./store.mjs";

export async function importCbom(db, workspace, bom) {
  // Import only the supported inventory subset. Preserve provenance separately
  // from Buoy source findings, and never store arbitrary attachments or keys.
  if (
    bom?.specVersion !== "1.6" ||
    !Array.isArray(bom.components) ||
    bom.components.length > 50000
  )
    throw new RequestError(
      422,
      "Expected a CycloneDX 1.6 component inventory.",
    );
  try {
    validateCbom(bom);
  } catch {
    throw new RequestError(422, "Invalid or unsupported CycloneDX input.");
  }
  const components = bom.components
    .filter((c) => ["library", "cryptographic-asset"].includes(c.type))
    .map((c) => ({
      type: c.type,
      name: c.name,
      reference: c["bom-ref"] ?? null,
      assetType: c.cryptoProperties?.assetType ?? null,
    }));
  const contentHash = createHash("sha256")
    .update(JSON.stringify(bom))
    .digest("hex");
  const result = await db.query(
    `INSERT INTO cbom_imports(id,workspace,content_hash,components)
      VALUES($1,$2,$3,$4::jsonb) ON CONFLICT(workspace,content_hash)
      DO UPDATE SET content_hash=excluded.content_hash RETURNING id,imported_at`,
    [randomUUID(), workspace, contentHash, JSON.stringify(components)],
  );
  return { ...result.rows[0], components: components.length };
}
