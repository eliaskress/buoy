import { hostedDatabase, migrate } from "../hosted/db.mjs";

const db = hostedDatabase();
try {
  await migrate(db);
} finally {
  await db.close();
}
