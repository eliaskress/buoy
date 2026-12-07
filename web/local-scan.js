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
  let pythonUnavailable = false;
  for (const file of [...files].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )) {
    if (names.has(file.name))
      throw Error(
        "Use the CLI for files with identical names in different directories.",
      );
    names.add(file.name);
    const go = file.name.endsWith(".go");
    const python = file.name.endsWith(".py");
    const native = exports.mobileGrammar(file.name);
    if (!go && !python && !native && !/\.[cm]?[jt]sx?$/i.test(file.name)) {
      report.coverage.unsupported++;
      continue;
    }
    if (file.size > 1024 * 1024) {
      report.coverage.skipped.push({ file: file.name, reason: "size limit" });
      continue;
    }
    const source = await file.text();
    const binary = source.includes("\0") && (go || python || native || source.includes("\uFFFD"));
    let matches = null;
    let reason = binary ? "binary source" : "syntax error";
    if (!binary) {
      try {
        if (python) {
          reason = "Python parser unavailable or failed";
          if (!pythonUnavailable) matches = (await browserPython(source))?.map(row => ({ file: file.name, ...row }));
          if (baseURL?.protocol === "file:") reason = "Python browser scanning requires the HTTP(S) dashboard";
        } else if (native) {
          reason = native + " parser unavailable, timed out or could not parse source";
          matches = (await browserNative(source, native))?.map(row => ({ file: file.name, ...row }));
        } else {
          matches = go ? exports.analyzeGo(file.name, source) : exports.analyze(file.name, source);
        }
      } catch {
        if (python) {
          pythonUnavailable = true;
          if (baseURL?.protocol === "file:") reason = "Python browser scanning requires the HTTP(S) dashboard";
        }
      }
    }
    if (!matches) {
      report.coverage.skipped.push({
        file: file.name,
        reason,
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
