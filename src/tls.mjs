import { resolve4 } from "node:dns/promises";
import { isIP } from "node:net";
import tls from "node:tls";
import { RequestError } from "./store.mjs";
export function publicIPv4(ip) {
  if (isIP(ip) !== 4) return false;
  const [a, b, c] = ip.split(".").map(Number);
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 &&
      (b === 168 || b === 0 || b === 2 || (b === 88 && c === 99))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  );
}
export function assessHost(
  input,
  authorized,
  resolver = resolve4,
  connect = tls.connect,
) {
  const host = typeof input === "string" ? input.toLowerCase() : "";
  if (
    !host.includes(".") ||
    host.length > 253 ||
    isIP(host) ||
    !host
      .split(".")
      .every((p) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)) ||
    !authorized.includes(host)
  )
    throw new RequestError(
      403,
      "Select an authorized hostname from the server configuration.",
    );
  return new Promise((resolve, reject) => {
    let done = false,
      socket;
    function finish(err, data) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket?.destroy();
      if (err) reject(err);
      else resolve(data);
    }
    const timer = setTimeout(
      () => finish(new RequestError(504, "TLS assessment timed out.")),
      6000,
    );
    Promise.resolve()
      .then(() => resolver(host))
      .then((addresses) => {
        if (done) return;
        if (!addresses.length || !addresses.every(publicIPv4))
          throw new RequestError(422, "Public IPv4 destination required.");
        socket = connect(
          {
            host: addresses[0],
            port: 443,
            servername: host,
            rejectUnauthorized: true,
            minVersion: "TLSv1.2",
          },
          () => {
            try {
              const cert = socket.getPeerX509Certificate(),
                key = cert.publicKey,
                ephemeral = socket.getEphemeralKeyInfo();
              finish(null, {
                hostname: host,
                observedAt: new Date().toISOString(),
                protocol: socket.getProtocol(),
                cipher: socket.getCipher().standardName,
                certificate: {
                  keyType: key.asymmetricKeyType,
                  keyBits: key.asymmetricKeyDetails?.modulusLength ?? null,
                  validTo: cert.validTo,
                  fingerprint256: cert.fingerprint256,
                },
                negotiatedGroup: ephemeral?.name ?? null,
                scope: "One verified HTTPS handshake from this host.",
              });
            } catch {
              finish(
                new RequestError(502, "Peer certificate could not be read."),
              );
            }
          },
        );
        socket.once("error", () =>
          finish(new RequestError(502, "TLS verification failed.")),
        );
      })
      .catch((e) =>
        finish(
          e instanceof RequestError
            ? e
            : new RequestError(502, "Destination lookup failed."),
        ),
      );
  });
}
