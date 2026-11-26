# Hash & Sign Lab

**Understand Hashing. Experience Cryptography. Verify Trust.**

Hash & Sign Lab is a local educational web application for real SHA-256 hashing, RSA key generation, digital signatures, signature verification, and file integrity comparison. The frontend is vanilla HTML, CSS, and JavaScript; cryptographic operations run in Java with JCA.

## Features

- SHA-256 text hashes with UTF-8 byte and character counts, copy, and clear controls.
- Two-input hash comparison with exact differing digest characters and real bit-distance measurements for an avalanche-effect demonstration.
- File SHA-256 comparison in memory (10 MB per file maximum); uploads are neither executed nor saved.
- Session-scoped RSA 2048-bit (default) or 3072-bit key pair generation.
- RSA public key display in X.509 SubjectPublicKeyInfo Base64 format, plus its SHA-256 fingerprint.
- SHA256withRSA message signing and verification with a tampering workflow.
- Optional private key inspection after a confirmation dialog. Private keys are never included in default responses and are not stored in browser storage.
- Beginner-friendly cryptography explanations and a compact workflow visualization.

## Technology

- Java 17 or later
- Spring Boot 3.4
- Maven
- JCA: `MessageDigest`, `KeyPairGenerator`, `Signature`, `KeyFactory`
- HTML5, CSS3, vanilla JavaScript, and Fetch API

No Keytool, X.509 certificate creation, keystores, certificate authorities, PKI, or database are used.

## Run locally

Install a JDK 17+ and Maven 3.9+. From this folder run:

```powershell
mvn spring-boot:run
```

Open <http://localhost:8080>. In VS Code, open this project folder, open **Terminal → New Terminal**, run the command above, then visit the URL. Stop with Ctrl+C. To build and run a jar:

```powershell
mvn package
java -jar target/hash-sign-lab-1.0.0.jar
```

## How to use the modules

1. **SHA-256:** enter text and generate a digest. Compare two strings to see which hexadecimal characters differ and how many output bits changed. Select two files for a byte-for-byte integrity comparison.
2. **RSA keys:** generate a 2048- or 3072-bit pair. The public key is displayed for sharing. The private key remains in the Java server session unless you deliberately confirm the optional inspection action.
3. **Digital signature:** enter a message and select **Sign message**. The app separately displays the message digest for learning; Java's `SHA256withRSA` `Signature` API hashes internally while signing.
4. **Verification:** load the last signature or paste a message and signature. By default the active session public key is used; paste another public key to select a different one. Edit one character and verify again to demonstrate tampering.
5. **Learn & Visualize:** review SHA-256, RSA, digital signatures, and the end-to-end workflow.

## SHA-256 example

UTF-8 input `Hello Madhav` produces:

```text
77294066693f11863182e03e8eaf009d73e591eeb9d4198f3637a620bdca37f0
```

Every SHA-256 digest is 256 bits (32 bytes, 64 hexadecimal characters). The avalanche module counts differing output bits directly from the two generated digests. It does not invent compression-round values; its internal section explains the real padding, 512-bit blocks, initial state, and 64 rounds conceptually.

## API

All endpoints are same-origin and use the browser's HttpOnly session cookie.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/hash` | JSON `{"text":"Hello Madhav"}` → SHA-256, byte and character counts |
| POST | `/api/hash/compare` | JSON `{"first":"...","second":"..."}` → hashes, same-content flag, different bits and percentage |
| POST | `/api/hash/file` | multipart `first` and `second` files → fingerprints, sizes and content comparison |
| POST | `/api/rsa/generate` | JSON `{"bits":2048}` → session key pair's public information |
| POST | `/api/rsa/private-key` | JSON `{"confirm":true}` → private key only after explicit inspection request; response is `no-store` |
| POST | `/api/sign` | JSON `{"message":"..."}` → digest, Base64 signature and public key |
| POST | `/api/verify` | JSON `{"message":"...","signature":"...","publicKey":null}` → actual verification result |

If `publicKey` is omitted or null, verification uses the public key in the current session. Otherwise it accepts a Base64 X.509 SubjectPublicKeyInfo key, optionally wrapped in `BEGIN/END PUBLIC KEY` lines.

## Project structure

```text
src/main/java/edu/signtrust/
  SignTrustApplication.java
  CryptoController.java
  CryptoService.java
  ApiExceptionHandler.java
src/main/resources/
  application.properties
  static/index.html
  static/style.css
  static/app.js
src/test/java/edu/signtrust/
  CryptoServiceTest.java
  CryptoControllerTest.java
```

## Security considerations and limitations

- RSA private/public key objects live only in the server-side `HttpSession` memory and expire after 30 minutes of inactivity. Generating another pair replaces that session's active pair. A server restart clears all active keys.
- The default RSA API response contains only public information. Private-key inspection requires a browser confirmation and an explicit `confirm: true` API request. Its response is marked `Cache-Control: no-store`; never copy, share, or publish that private key.
- No key is stored in `localStorage`, `sessionStorage`, a keystore, or a file. File content is read in memory for hashing and not persisted.
- This is a local single-user teaching tool, not an authenticated multi-user production service. Do not expose it publicly or use it to protect production keys. A valid signature only matches a key; it does not authenticate a real-world identity without a trustworthy key-to-identity process.
- Input messages are limited to 1 MB; each file is limited to 10 MB.

## Tests

Run:

```powershell
mvn test
```

The tests cover the `Hello Madhav` known digest, determinism, changed input, fixed digest length, avalanche distance, RSA key generation, successful signing/verification, modified message rejection, wrong public key rejection, invalid Base64, file comparison, and per-session key isolation.
