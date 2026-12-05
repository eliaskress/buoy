import { X509Certificate } from "node:crypto";
const protocols = new Set(["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSLv3"]);
export function configuration(file, text) {
  const findings = [];
  function emit(line, library, method, purpose, algorithm) {
    findings.push({
      file,
      line,
      library,
      method,
      purpose,
      algorithm,
      evidence: "configuration declaration",
    });
  }
  if (/\.(?:pem|crt)$/i.test(file)) {
    const certs =
      text.match(
        /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
      ) ?? [];
    for (const pem of certs) {
      try {
        const cert = new X509Certificate(pem);
        const algorithm = cert.publicKey.asymmetricKeyType;
        emit(
          text.slice(0, text.indexOf(pem)).split("\n").length,
          "X.509",
          "publicKey",
          "certificate public key",
          algorithm,
        );
      } catch {
        return null;
      }
    }
    return findings;
  }
  for (const [index, raw] of text.split("\n").entries()) {
    const line = raw.split("#", 1)[0].trim();
    const tlsGroups = line.match(/^ssl_ecdh_curve\s+([^;]+);$/);
    if (tlsGroups) {
      for (const group of tlsGroups[1].split(":")) {
        if (["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"].includes(group))
          emit(index + 1, "Nginx", "ssl_ecdh_curve", "configured TLS group", group);
      }
    }
    const nginx = line.match(/^ssl_protocols\s+([^;]+);$/);
    const apache = line.match(/^SSLProtocol\s+(.+)$/i);
    if (nginx || apache) {
      for (const token of (nginx ?? apache)[1].split(/\s+/)) {
        const protocol = token.replace(/^\+/, "");
        if (protocols.has(protocol))
          emit(
            index + 1,
            nginx ? "Nginx" : "Apache",
            nginx ? "ssl_protocols" : "SSLProtocol",
            "configured TLS protocol",
            protocol,
          );
      }
    }
    if (/(?:^|\/)(?:sshd?_config)$/.test(file)) {
      const directive = line.match(/^(Ciphers|KexAlgorithms)\s+(.+)$/i);
      if (directive)
        for (const value of directive[2].split(",")) {
          if (
            [
              "aes128-ctr",
              "aes256-ctr",
              "aes256-gcm@openssh.com",
              "chacha20-poly1305@openssh.com",
              "curve25519-sha256",
              "diffie-hellman-group14-sha256",
            ].includes(value)
          )
            emit(
              index + 1,
              "OpenSSH",
              directive[1],
              "configured SSH algorithm",
              value,
            );
        }
    }
  }
  return findings;
}
