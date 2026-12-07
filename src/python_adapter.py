"""Parse a single Python file from stdin in an isolated interpreter."""
import ast
import json
import sys

METHODS = {"hashlib": {"sha1", "sha224", "sha256", "sha384", "sha512", "md5", "sha3_256", "sha3_512", "new"}, "hmac": {"new", "digest"}}
HASHES = METHODS["hashlib"] - {"new"}
FIXED = {
    "cryptography.hazmat.primitives.hashes": {"SHA1":"sha1","SHA256":"sha256","SHA384":"sha384","SHA512":"sha512","MD5":"md5"},
    "cryptography.hazmat.primitives.asymmetric.rsa": {"generate_private_key":"rsa"},
    "cryptography.hazmat.primitives.asymmetric.ec": {"generate_private_key":"ec"},
    "cryptography.hazmat.primitives.ciphers.algorithms": {"AES":"aes","ChaCha20":"chacha20"},
    "Crypto.Cipher.AES": {"new":"aes"},
    "Crypto.Hash.SHA256": {"new":"sha256"},
    "Crypto.Hash.MD5": {"new":"md5"},
}
for package, methods in FIXED.items():
    METHODS[package] = set(methods)
METHODS["jwt"] = {"encode"}
METHODS["ssl"] = {"create_default_context", "SSLContext"}
METHODS["OpenSSL.crypto"] = {"sign","verify"}
API_PURPOSES = {
    "secrets": {"token_bytes": "random byte generation", "compare_digest": "timing-safe comparison"},
    "os": {"urandom": "random byte generation"},
    "hmac": {"compare_digest": "timing-safe comparison"},
    "hashlib": {"pbkdf2_hmac": "key derivation", "scrypt": "key derivation"},
    "cryptography.hazmat.primitives.kdf.hkdf": {"HKDF": "key derivation configuration"},
    "cryptography.hazmat.primitives.kdf.pbkdf2": {"PBKDF2HMAC": "key derivation configuration"},
}
KDFS = {"HKDF": "hkdf", "PBKDF2HMAC": "pbkdf2", "pbkdf2_hmac": "pbkdf2", "scrypt": "scrypt"}
for package, methods in API_PURPOSES.items():
    METHODS.setdefault(package, set()).update(methods)
JWT_ALGORITHMS = {"rs256","ps256","es256","hs256","eddsa"}
def scan_source(source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None

    bindings = {}
    excluded = set()
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name in METHODS:
                    bindings[alias.asname or alias.name] = (alias.name, None)
        if isinstance(statement, ast.ImportFrom) and not statement.level and statement.module in METHODS:
            for alias in statement.names:
                if alias.name in METHODS[statement.module]:
                    bindings[alias.asname or alias.name] = (statement.module, alias.name)
        if isinstance(statement, ast.ImportFrom) and not statement.level:
            for alias in statement.names:
                package = (statement.module or "") + "." + alias.name
                if package in METHODS:
                    bindings[alias.asname or alias.name] = (package, None)
    # Suppress ambiguous names even when shadowing occurs in a different scope.
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            excluded.add(node.id)
        if isinstance(node, ast.arg):
            excluded.add(node.arg)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            excluded.add(node.name)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                if node not in tree.body or (isinstance(node, ast.Import) and alias.name not in METHODS) or (isinstance(node, ast.ImportFrom) and node.module not in METHODS and ((node.module or "") + "." + alias.name) not in METHODS):
                    excluded.add(name)

    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        base = fn.value if isinstance(fn, ast.Attribute) else fn
        if not isinstance(base, ast.Name) or base.id in excluded or base.id not in bindings:
            continue
        lib, imported = bindings[base.id]
        if isinstance(fn, ast.Attribute) and imported is not None:
            continue
        method = fn.attr if isinstance(fn, ast.Attribute) else imported
        if method not in METHODS[lib]:
            continue
        purpose = "digest" if lib == "hashlib" else "authentication"
        algorithm = None
        api_purpose = API_PURPOSES.get(lib, {}).get(method)
        if api_purpose:
            purpose = api_purpose
            algorithm = KDFS.get(method)
        elif lib in FIXED:
            algorithm = FIXED[lib][method]
            if lib == "Crypto.Cipher.AES" and method == "new":
                mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
                if isinstance(mode, ast.Attribute) and isinstance(mode.value, ast.Name):
                    qualifier = mode.value.id
                    if qualifier not in excluded and bindings.get(qualifier) == (lib, None):
                        modes = {"MODE_ECB": "aes-ecb", "MODE_CBC": "aes-cbc", "MODE_GCM": "aes-gcm"}
                        algorithm = modes.get(mode.attr, algorithm)
            if lib.endswith(".hashes") or lib.startswith("Crypto.Hash"):
                purpose = "digest"
            elif method == "generate_private_key":
                purpose = "key generation"
            else:
                purpose = "cipher construction"
        elif lib == "jwt":
            purpose = "signature"
            arg = next((k.value for k in node.keywords if k.arg == "algorithm"), None)
            if arg is None and len(node.args) > 2:
                arg = node.args[2]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.lower() in JWT_ALGORITHMS:
                algorithm = arg.value.lower()
        elif lib == "ssl":
            purpose = "TLS context"
        elif lib == "OpenSSL.crypto":
            purpose = "signature" if method == "sign" else "verification"
        else:
            algorithm = method if lib == "hashlib" and method in HASHES else None
            if algorithm is None:
                index, keyword = (0, "name") if lib == "hashlib" else (2, "digestmod" if method == "new" else "digest")
                arg = node.args[index] if len(node.args) > index else next((k.value for k in node.keywords if k.arg == keyword), None)
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.lower() in HASHES:
                    algorithm = arg.value.lower()
        found.append(dict(line=node.lineno, library=lib, method=method, algorithm=algorithm,
                          purpose=purpose,
                          evidence="explicit static usage" if algorithm else "explicit API call" if api_purpose else "unresolved algorithm"))
    return sorted(found, key=lambda f: f["line"])


if __name__ == "__main__":
    print(json.dumps(scan_source(sys.stdin.buffer.read())))
