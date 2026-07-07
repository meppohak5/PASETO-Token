# PASETO Tokens — Burp Suite Extension

A Burp Suite extension for decoding and manipulating **PASETO**
(Platform-Agnostic Security Tokens), the modern, misuse-resistant alternative to
JWT. It is the PASETO counterpart to the well-known *JSON Web Tokens (JWT4B)*
extension: it recognises tokens automatically, decodes them inline in the HTTP
editors, and — for `public` (signed) tokens — verifies signatures and re-signs
edited claims.

**Author:** Mayur Patil

---

## What it does

- **Automatic recognition.** Detects PASETO tokens in the `Authorization: Bearer`
  header, in `Cookie` / `Set-Cookie` headers, and anywhere in the request or
  response body.
- **Decode & inspect.** Shows the version (`v1`–`v4`), purpose (`local` /
  `public`), the readable claims (for `public` tokens), the footer (which PASETO
  authenticates but does not encrypt), and the raw signature.
- **Verify signatures.** Supply the public key and confirm whether a `public`
  token's signature is valid. Supports all four versions:
  - `v1` — RSASSA-PSS (SHA-384 / MGF1-SHA-384 / 48-byte salt)
  - `v2` — Ed25519
  - `v3` — ECDSA over P-384 with SHA-384
  - `v4` — Ed25519
- **Flexible key input.** The key box accepts whatever a target exposes, with no
  manual conversion:
  - **PASERK** — `k1.public.` / `k1.secret.` (RSA), `k3.public.` (compressed
    P-384) / `k3.secret.` (scalar), `k2/k4.public.` / `k2/k4.secret.` (Ed25519).
  - **PEM** — standard `PUBLIC KEY` / `PRIVATE KEY` / `RSA PRIVATE KEY` /
    `EC PRIVATE KEY` blocks.
  - **Raw hex** — e.g. a 32-byte Ed25519 key or a compressed P-384 point.
- **Re-sign edited claims.** Change the claims or footer, provide the secret key,
  and the extension mints a fresh, correctly-signed token that is injected back
  into the message — ideal for testing authorization/claims tampering.
- **Local (encrypted) tokens.** For `v4.local`, paste the symmetric key to
  **Decrypt** and reveal the claims, edit them, and **Encrypt** to forge a fresh
  valid token that is injected into the request. The symmetric key is accepted as
  a `k4.local` PASERK, 64 hex characters, or a 32-byte passphrase. `v4.local`
  uses XChaCha20 + BLAKE2b, both implemented in pure Java and validated against
  the official vectors — so no third-party library is required. (Other `local`
  versions are decoded structurally; their encryption is a roadmap item.)
- **Attack helper.** *Strip footer* removes the footer while leaving the original
  signature in place, producing a token whose footer binding no longer matches.
  A correct server must reject it; a vulnerable one may not.
- **Switch version / purpose.** Two selectors (`v1`-`v4` and `public`/`local`) let
  you emit whichever token type you want regardless of what was intercepted -
  useful for purpose-confusion testing. Claims are signed/encrypted exactly as
  shown (WYSIWYG) - no reformatting - so the payload is byte-for-byte what you
  provide, which matters for servers that are strict about the decrypted bytes.
- **Right-click decode.** A *Decode PASETO* context-menu item dumps the decoded
  structure to the extension output.

`v4.local` tokens can be fully decrypted, edited and re-encrypted once you supply
the symmetric key. Other `local` versions are decoded structurally (version,
purpose, nonce, ciphertext+tag) pending encryption support.

---

## How it meets the BApp Store acceptance criteria

| Criterion | How this extension satisfies it |
|---|---|
| **Unique function** | No PASETO extension exists in the BApp Store; JWT4B covers JWT only. |
| **Clear, descriptive name** | "PASETO Tokens", with a one-line summary in the manifest. |
| **Operates securely** | All HTTP message content is treated as untrusted; parsing and display never throw on malformed or hostile input (`isEnabledFor` and the parser are exception-guarded). Only user-entered GUI data drives signing/encryption. |
| **Includes all dependencies** | Every operation uses the JDK's own crypto providers plus pure-Java XChaCha20/BLAKE2b — **no** third-party runtime libraries, so there are no version mismatches and the jar is self-contained. |
| **Uses threads to maintain responsiveness** | The extension performs no HTTP and no slow work; all operations are local and sub-millisecond, so the Swing EDT is never blocked. No background threads are created. |
| **Unloads cleanly** | Every registration is tracked and deregistered in an `ExtensionUnloadingHandler`. |
| **Uses Burp networking** | Not applicable — the extension never makes network requests. |
| **Supports offline working** | Fully offline; no online services or definitions are fetched. |
| **Copes with large projects** | The editor keeps only the *current* request/response reference, refreshed on each `setRequestResponse`; it never scans the site map or proxy history. |
| **Provides a parent for GUI elements** | Any dialog is parented to `SwingUtils.suiteFrame()`. |
| **Uses the Montoya API artifact** | Referenced via Gradle as a `compileOnly` dependency (`net.portswigger.burp.extensions:montoya-api`). |

---

## Submitting to the BApp Store

1. Push this repository to GitHub (it already contains the Gradle wrapper, source,
   `LICENSE`, and CI that builds the jar on every push).
2. Confirm `./gradlew jar` produces `build/libs/paseto-tokens.jar`.
3. Follow PortSwigger's submission process at
   <https://portswigger.net/burp/documentation/desktop/extensions/creating> and
   submit the repository. `BappManifest.bmf` (in `bapp/`) provides the store
   metadata; PortSwigger assigns the UUID and signs the packaged `.bapp` on
   acceptance.

---

## Build

```bash
./gradlew jar
# -> build/libs/paseto-tokens.jar
```

Adjust the `montoya-api` version in `build.gradle` to match your Burp release.

## Install (manual)

Burp → **Extensions** → **Installed** → **Add** → Extension type **Java** →
select `build/libs/paseto-tokens.jar`.

A pre-built `dist/paseto-tokens.jar` is included so you can load it without
building.

---

## Cryptographic correctness

The signing/verification core is validated against the **official PASETO test
vectors** (`verification/vectors/`, from the `paseto-standard/test-vectors`
project). The harness parses each official `public` token, verifies its
signature, re-signs the same message, and re-verifies — for v1–v4. It also
confirms that tampered payloads and mismatched implicit assertions are rejected.

Reproduce it:

```bash
# compile the crypto + model, then the harness
javac -d out $(find src/main/java/paseto/crypto src/main/java/paseto/model \
                    src/main/java/paseto/helpers -name '*.java')
javac -cp out -d out verification/VectorVerification.java
java  -cp out VectorVerification
# -> 12 passed, 0 failed
```

---

## PASETO vs JWT — why this matters

PASETO removes the footguns that make JWT dangerous: there is no `alg` header to
confuse, no `alg:none`, and the version+purpose are fixed by the token format
itself. The interesting test surface therefore shifts to *key handling*, *footer
trust*, *implicit-assertion binding*, and *version/purpose confusion* — which is
exactly what this extension is built to exercise.

## Practice material

`verification/sample-tokens.txt` contains ready-to-use, self-verifying sample
tokens for **v1 (RSA)**, **v2 (Ed25519)** and **v3 (ECDSA-P384)**, each with its
keys in both PEM and PASERK form. Paste a token into an `Authorization: Bearer`
header in Repeater, open the PASETO tab, and use the paired key to practice
verifying, re-signing and footer-stripping across all three key formats.

## Where real-world keys come from

For `public` tokens the **secret key lives only on the issuing server** — you
normally won't (and shouldn't) have it; finding one exposed client-side is itself
a critical finding. The **public key** is meant to be shareable and often appears
in API docs, a keys endpoint (`/keys`, `/jwks`, `/.well-known/…`), a PASERK
string in config, or client/mobile code. Note that most high-value tests
(replay, expiry, cross-user `sub` swaps, and "does the server even verify?" —
edit claims but keep the original signature) need **no** server key at all;
key/algorithm-confusion tests use a keypair **you** generate.
