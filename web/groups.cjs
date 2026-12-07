// Classify v1 observations at read time so saved inventories remain usable.
function inventoryGroup(finding) {
  if (finding.dependency) return "Inherited cryptography";
  if (finding.purpose === "dependency") return "Dependency evidence";
  const path = "/" + finding.file.replaceAll("\\", "/").toLowerCase();
  if (
    /\/(output|dist|build|generated|coverage)\//.test(path) ||
    /\.generated\./.test(path)
  )
    return "Generated / output";
  if (
    /\/(scripts?|tests?|__tests__|fixtures?|examples?|benchmarks?|tools)\//.test(
      path,
    ) ||
    /\.(test|spec)\.[^/]+$/.test(path) ||
    /_test\.go$/.test(path)
  )
    return "Scripts / tests";
  if (finding.evidence === "configuration declaration") return "Configuration";
  if (/\/(src|app|apps|lib|internal|cmd)\//.test(path))
    return "Application source";
  return "Other source";
}
function inventoryCounts(findings) {
  const counts = {
    "Application source": 0,
    "Scripts / tests": 0,
    "Generated / output": 0,
    "Dependency evidence": 0,
    Configuration: 0,
    "Other source": 0,
  };
  if (findings.some(f => f.dependency)) counts["Inherited cryptography"] = 0;
  for (const finding of findings) counts[inventoryGroup(finding)]++;
  return counts;
}
if (typeof module !== "undefined" && module.exports)
  module.exports = { inventoryGroup, inventoryCounts };
