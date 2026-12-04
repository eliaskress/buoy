globalThis.scanBuoyFiles = async function (files) {
  if (files.length > 250)
    throw Error("Select at most 250 source files per browser scan.");
  const report = {
    version: 1,
    adapter: "buoy-static-v1",
    coverage: { analyzed: 0, unsupported: 0, excluded: 0, skipped: [] },
    findings: [],
  };
  const names = new Set();
  for (const file of [...files].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )) {
    if (names.has(file.name))
      throw Error(
        "Use the CLI for files with identical names in different directories.",
      );
    names.add(file.name);
    if (!/\.[cm]?[jt]sx?$/i.test(file.name)) {
      report.coverage.unsupported++;
      continue;
    }
    if (file.size > 1024 * 1024) {
      report.coverage.skipped.push({ file: file.name, reason: "size limit" });
      continue;
    }
    const source = await file.text();
    const matches = source.includes("\0")
      ? null
      : exports.analyze(file.name, source);
    if (!matches) {
      report.coverage.skipped.push({
        file: file.name,
        reason: "unsupported source or syntax error",
      });
      continue;
    }
    report.coverage.analyzed++;
    const occurrences = new Map();
    for (const f of matches) {
      const key = JSON.stringify([f.file, f.library, f.method, f.algorithm]);
      const index = occurrences.get(key) ?? 0;
      occurrences.set(key, index + 1);
      const bytes = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(key + "/" + index),
      );
      const id = Array.from(new Uint8Array(bytes), (n) =>
        n.toString(16).padStart(2, "0"),
      ).join("");
      report.findings.push({ id, ...f });
    }
  }
  return report;
};
