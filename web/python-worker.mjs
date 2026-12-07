import { loadPyodide } from "./pyodide.mjs";
import adapter from "./python-source.mjs";

const ready = loadPyodide().then(runtime => {
  const globals = runtime.toPy(new Map([["__name__", "buoy_python_adapter"]]));
  runtime.runPython(adapter, { globals });
  return { runtime, globals };
});

globalThis.onmessage = async ({ data }) => {
  try {
    const { runtime, globals } = await ready;
    globals.set("buoy_source", data);
    try {
      const rows = JSON.parse(runtime.runPython("json.dumps(scan_source(buoy_source.encode('utf-8')))", { globals }));
      postMessage({ ok: true, rows });
    } finally {
      globals.delete("buoy_source");
    }
  } catch {
    postMessage({ ok: false });
  }
};
