import { readFileSync } from "node:fs";
export function dashboardTemplate() {
  const read = (name) =>
    readFileSync(new URL("../web/" + name, import.meta.url), "utf8");
  return read("index.html").replace(
    '<script src="groups.cjs"></script>',
    () => "<script>" + read("groups.cjs") + "</script>",
  );
}
