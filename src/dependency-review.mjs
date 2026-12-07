import {readFileSync} from "node:fs";
import semver from "semver";

const snapshot=()=>JSON.parse(readFileSync(new URL("./dependency-feed.json",import.meta.url)));
const ecosystems = { npm: "npm", pypi: "PyPI", golang: "Go", maven: "Maven", swift: "Swift", cocoapods: "CocoaPods" };
const packageName = (name, ecosystem) => ecosystem === "PyPI"
  ? name.toLowerCase().replace(/[-_.]+/g, "-")
  : name;

function versionFor(ecosystem, value) {
  if (typeof value !== "string") return null;
  if (ecosystem === "Go") return semver.valid(value.replace(/^v/, ""));
  if (ecosystem === "PyPI") {
    // Compare final releases with up to three numeric components. Explicit
    // affected versions can still match prereleases and other PEP 440 forms.
    if (!/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){0,2}$/.test(value)) return null;
    return semver.valid([...value.split("."), "0", "0"].slice(0, 3).join("."));
  }
  return semver.valid(value);
}

function matchVersion(affected, raw) {
  if (!raw) return "needs verification";
  const { ecosystem } = affected.package;
  const version = versionFor(ecosystem, raw);
  if (affected.versions?.includes(raw) || (version && affected.versions?.some(value => versionFor(ecosystem, value) === version))) return "affected version";
  if (!version) return "needs verification";
  let unknown=false;
  for(const range of affected.ranges??[]) {
    if(range.type!=="SEMVER" && !(ecosystem === "PyPI" && range.type === "ECOSYSTEM")){unknown=true;continue;}
    let start=null;
    for(const e of range.events) {
      if(e.introduced!==undefined){
        if (start !== null) unknown = true;
        start=e.introduced==="0" ? "0" : versionFor(ecosystem,e.introduced);
        if (start === null) unknown = true;
        continue;
      }
      const end=versionFor(ecosystem,e.fixed??e.last_affected??e.limit);
      if(start===null || !end){unknown=true;start=null;continue;}
      if((start==="0" || semver.gte(version,start)) && (e.last_affected?semver.lte(version,end):semver.lt(version,end)))return "affected version";
      start=null;
    }
    if(start==="0" || (semver.valid(start) && semver.gte(version,start)))return "affected version";
  }
  return unknown || (!affected.ranges?.length && !affected.versions?.length)?"needs verification":"outside reviewed range";
}

function packagesInBom(bom) {
  const packages = [];
  const pending = [...bom.components];
  while (pending.length) {
    const pkg = pending.pop();
    if (!pkg || typeof pkg !== "object") continue;
    if (Array.isArray(pkg.components)) pending.push(...pkg.components);
    if (typeof pkg.purl !== "string") continue;
    const match = /^pkg:([a-z]+)\/([^@?#]+)(?:@([^?#]+))?(?:\?([^#]*))?(?:#.*)?$/.exec(pkg.purl);
    const ecosystem = match && Object.hasOwn(ecosystems, match[1]) && ecosystems[match[1]];
    if (!ecosystem) continue;
    try {
      const coordinate = decodeURIComponent(match[2]);
      const version = match[3] ? decodeURIComponent(match[3]) : null;
      const name = packageName(ecosystem === "Maven" ? coordinate.replace(/\/([^/]+)$/, ":$1") : coordinate, ecosystem);
      const qualifiers = new URLSearchParams(match[4]);
      const unverified = ["repository_url", "download_url", "vcs_url", "checksum"].some(key => qualifiers.has(key));
      packages.push({
        ecosystem, name, version, declared: null, path: typeof pkg["bom-ref"] === "string" ? pkg["bom-ref"] : name,
        relationship: "SBOM component", comparable: !unverified && (!pkg.version || pkg.version === version),
      });
    } catch {
      // A malformed package URL has no usable identity or version.
    }
  }
  return packages;
}

function packagesInNpmLock(lock, manifest) {
  const root = lock.packages[""] ?? manifest;
  const declared = { ...root.dependencies, ...root.devDependencies, ...root.optionalDependencies, ...root.peerDependencies };
  const packages = [];
  const names = new Set();
  for (const [path, pkg] of Object.entries(lock.packages)) {
    if (!path || !pkg) continue;
    const name = pkg.name ?? path.split("node_modules/").pop();
    names.add(name);
    packages.push({
      ecosystem: "npm", name, version: typeof pkg.version === "string" ? pkg.version : null,
      declared: Object.hasOwn(declared, name) ? declared[name] : null, path,
      relationship: path === "node_modules/" + name && Object.hasOwn(declared, name) ? "direct" : "transitive or workspace",
      comparable: typeof pkg.resolved === "string" && pkg.resolved.startsWith("https://registry.npmjs.org/" + name + "/-/"),
    });
  }
  for (const [name, requirement] of Object.entries(declared)) {
    if (!names.has(name)) packages.push({
      ecosystem: "npm", name, version: null, declared: requirement, path: "", relationship: "direct", comparable: false,
    });
  }
  return packages;
}

export function dependencyReview(lock,manifest={},feed=snapshot(),now=Date.now()) {
  const bom = lock?.bomFormat === "CycloneDX" && Array.isArray(lock.components);
  if (!bom && (![2,3].includes(lock?.lockfileVersion) || !lock.packages || typeof lock.packages!=="object")) {
    throw Error("Expected npm package-lock version 2 or 3, or a CycloneDX JSON SBOM with package URLs.");
  }
  if (!Array.isArray(feed?.advisories) || !Number.isFinite(Date.parse(feed.retrieved))) throw Error("Expected a reviewed OSV snapshot with a retrieval date and advisories.");
  const packages = bom ? packagesInBom(lock) : packagesInNpmLock(lock, manifest);
  const index = new Map();
  for (const pkg of packages) {
    const key = pkg.ecosystem + "/" + pkg.name;
    if (!index.has(key)) index.set(key, []);
    index.get(key).push(pkg);
  }
  const evidence=[],seen=new Set();
  for(const advisory of [...feed.advisories].sort((a,b)=>b.modified.localeCompare(a.modified))){
    const ids=[advisory.id,...(advisory.aliases??[])];
    if(ids.some(id=>seen.has(id)))continue;
    ids.forEach(id=>seen.add(id));
    if(advisory.withdrawn)continue;
    for (const affected of advisory.affected ?? []) {
      const { ecosystem, name } = affected.package;
      for (const { comparable, ...pkg } of index.get(ecosystem + "/" + packageName(name, ecosystem)) ?? []) {
        evidence.push({
          advisory: advisory.id, aliases: advisory.aliases ?? [], source: "https://osv.dev/vulnerability/" + encodeURIComponent(advisory.id),
          ...pkg, status: comparable ? matchVersion(affected, pkg.version) : "needs verification",
        });
      }
    }
  }
  return {retrieved:feed.retrieved,cacheOlderThanSevenDays:now-Date.parse(feed.retrieved)>7*86400000,reviewedRecords:feed.advisories.length,evidence,
    scope: bom
      ? "Offline OSV snapshot compared with reported SBOM package identities and versions. Verify package provenance and runtime applicability separately."
      : "Offline OSV snapshot compared with npm lock evidence. Verify unrecognized package origins and runtime applicability separately."};
}
