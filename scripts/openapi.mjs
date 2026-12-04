import { writeFileSync } from "node:fs";
const paths = {};
const schema = {
  type: "object",
  properties: {
    repository: { type: "string" },
    revision: { type: "string" },
    inventory: { $ref: "#/components/schemas/Inventory" },
  },
  required: ["repository", "revision", "inventory"],
};
function route(method, path, summary, body) {
  const parameters = Array.from(path.matchAll(/\{(\w+)\}/g), (m) => ({
    name: m[1],
    in: "path",
    required: true,
    schema: { type: "string" },
  }));
  const created = method === "post" && !path.startsWith("/v1/billing");
  const operation = {
    summary,
    parameters,
    responses: {
      [created ? "201" : "200"]: { description: "Success" },
      401: { description: "Invalid credential" },
      403: { description: "Insufficient scope" },
      422: { description: "Invalid input" },
    },
  };
  if (body)
    operation.requestBody = {
      required: true,
      content: { "application/json": { schema: body } },
    };
  paths[path] ??= {};
  paths[path][method] = operation;
}
route("post", "/v1/cboms", "Import a CycloneDX 1.6 inventory", {
  type: "object",
  required: ["bomFormat", "specVersion", "components"],
});
route(
  "get",
  "/v1/cboms/{id}",
  "Retrieve imported component metadata and content hash",
);
for (const kind of ["scans", "inventories"]) {
  route(
    "post",
    "/v1/" + kind,
    "Record a complete inventory for a repository revision",
    schema,
  );
  route("get", "/v1/" + kind + "/{id}", "Retrieve a workspace inventory");
}
for (const [path, label] of Object.entries({
  repositories: "List monitored repositories",
  "repositories/{repository}/history": "List repository revisions",
  findings: "List current findings",
  "findings/{id}": "Find current observations by fingerprint",
  algorithms: "List observed algorithms",
  policies: "List policy rules",
  "exports/{id}": "Export inventory or CycloneDX CBOM",
  "domain-assessments/{id}": "Retrieve a TLS observation",
  "billing/status": "Read current sandbox entitlement",
}))
  route("get", "/v1/" + path, label);
route("post", "/v1/domain-assessments", "Observe one authorized TLS endpoint", {
  type: "object",
  properties: { hostname: { type: "string" }, authorized: { const: true } },
  required: ["hostname", "authorized"],
});
for (const kind of ["checkout", "portal"])
  route("post", "/v1/billing/" + kind, "Open Stripe sandbox " + kind);
for (const p of [
  "repositories",
  "repositories/{repository}/history",
  "findings",
  "findings/{id}",
  "algorithms",
])
  paths["/v1/" + p].get.parameters.push({
    in: "query",
    name: "offset",
    schema: { type: "integer", minimum: 0 },
  });
for (const name of ["algorithm", "repository"])
  paths["/v1/findings"].get.parameters.push({
    in: "query",
    name,
    schema: { type: "string" },
  });
paths["/v1/exports/{id}"].get.parameters.push({
  in: "query",
  name: "format",
  schema: { enum: ["json", "cbom"] },
});
const Inventory = {
  type: "object",
  required: ["version", "adapter", "coverage", "findings"],
  properties: {
    version: { const: 1 },
    adapter: { const: "buoy-static-v1" },
    coverage: {
      type: "object",
      required: ["analyzed", "unsupported", "excluded", "skipped"],
      properties: {
        analyzed: { type: "integer", minimum: 0 },
        unsupported: { type: "integer", minimum: 0 },
        excluded: { type: "integer", minimum: 0 },
        skipped: { type: "array", maxItems: 0 },
      },
    },
    findings: {
      type: "array",
      maxItems: 50000,
      items: {
        type: "object",
        required: [
          "id",
          "file",
          "line",
          "library",
          "method",
          "purpose",
          "algorithm",
          "evidence",
        ],
        properties: {
          id: { type: "string", pattern: "^[0-9a-f]{64}$" },
          line: { type: "integer", minimum: 1 },
          algorithm: { type: ["string", "null"] },
          ...Object.fromEntries(
            ["file", "library", "method", "purpose", "evidence"].map((k) => [
              k,
              { type: "string" },
            ]),
          ),
        },
      },
    },
  },
};
writeFileSync(
  new URL("../web/openapi.json", import.meta.url),
  JSON.stringify(
    {
      openapi: "3.1.0",
      info: { title: "Buoy local inventory API", version: "0.1.0" },
      security: [{ bearer: [] }],
      paths,
      components: {
        securitySchemes: { bearer: { type: "http", scheme: "bearer" } },
        schemas: { Inventory },
      },
    },
    null,
    2,
  ) + "\n",
);
