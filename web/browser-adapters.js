const decodeWasm = text => Uint8Array.from(atob(text), char => char.charCodeAt(0));
const nativeLanguages = new Map();
let nativeRuntime;

async function browserNative(source, grammar) {
  nativeRuntime ??= TreeSitter.init({ wasmBinary: decodeWasm(nativeWasm.runtime) });
  await nativeRuntime;
  if (!nativeLanguages.has(grammar)) {
    nativeLanguages.set(grammar, TreeSitter.Language.load(decodeWasm(nativeWasm[grammar])));
  }
  const parser = new TreeSitter();
  try {
    parser.setLanguage(await nativeLanguages.get(grammar));
    parser.setTimeoutMicros(2000000);
    const tree = parser.parse(source);
    if (!tree) return null;
    try {
      return exports.analyzeMobileTree(tree, grammar);
    } finally {
      tree.delete();
    }
  } finally {
    parser.delete();
  }
}

const scriptURL = globalThis.document?.currentScript?.src || globalThis.document?.baseURI;
const baseURL = scriptURL && new URL(scriptURL);
let pythonWorker;
let pythonQueue = Promise.resolve();

function browserPython(source) {
  // Files live in the browser. Only our own static parser assets are fetched.
  if (!baseURL || !["https:", "http:"].includes(baseURL.protocol) || typeof Worker === "undefined") {
    throw Error("Python browser scanning requires the HTTP(S) dashboard.");
  }
  const run = pythonQueue.then(() => new Promise((resolve, reject) => {
    pythonWorker ??= new Worker(new URL("buoy-python/python-worker.mjs", baseURL), { type: "module" });
    const finish = (error, rows) => {
      clearTimeout(deadline);
      pythonWorker.onmessage = null;
      pythonWorker.onerror = null;
      if (error) {
        pythonWorker.terminate();
        pythonWorker = null;
        reject(error);
      } else resolve(rows);
    };
    const deadline = setTimeout(() => finish(Error("Python parser timed out.")), 30000);
    pythonWorker.onmessage = ({ data }) => finish(data.ok ? null : Error("Python parser failed."), data.rows);
    pythonWorker.onerror = () => finish(Error("Python parser unavailable."));
    pythonWorker.postMessage(source);
  }));
  pythonQueue = run.catch(() => {});
  return run;
}
