import Ajv from "ajv";
import addFormats from "ajv-formats";
import { readFileSync } from "node:fs";
const schema = JSON.parse(
  readFileSync(new URL("./schema/bom-1.6.json", import.meta.url)),
);
const validator = new Ajv({ strict: false, logger: false });
addFormats(validator);
// This exporter never emits signatures or SPDX license identifiers. Reject
// those branches explicitly to avoid network schema resolution.
validator.addSchema(false, "http://cyclonedx.org/schema/spdx.schema.json");
validator.addSchema(
  { definitions: { signature: false } },
  "http://cyclonedx.org/schema/jsf-0.82.schema.json",
);
const validate = validator.compile(schema);
export function validateCbom(bom) {
  if (!validate(bom))
    throw Error(
      "CycloneDX validation failed: " + validator.errorsText(validate.errors),
    );
  return bom;
}
