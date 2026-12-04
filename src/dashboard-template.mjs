import { readFileSync } from "node:fs";

export function dashboardTemplate() {
  const asset = (name) => new URL("../web/" + name, import.meta.url);
  const logo = readFileSync(asset("bluejettylogo-transparent.png")).toString("base64");
  const groups = readFileSync(asset("groups.cjs"), "utf8");
  return readFileSync(asset("dashboard.template.html"), "utf8")
    .replace('src="bluejettylogo-transparent.png"', () => 'src="data:image/png;base64,' + logo + '"')
    .replace('<script src="groups.cjs"></script>', () => "<script>" + groups + "</script>");
}
