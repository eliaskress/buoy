import { hostedDatabase, migrate } from "../hosted/db.mjs";
import { createWorkspace } from "../src/store.mjs";
import { writeFile } from "node:fs/promises";
const [name, output] = process.argv.slice(2);
if (!name || !output)
  throw Error("Supply workspace name and a new private credential file path.");
const db = hostedDatabase();
try {
  await migrate(db);
  const workspace = await createWorkspace(db, name);
  await writeFile(output, JSON.stringify(workspace), {
    mode: 0o600,
    flag: "wx",
  });
} finally {
  await db.close();
}
