# Changelog

All notable changes to this project are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-07-07

Initial release.

### Added
- Automatic recognition of PASETO tokens in the `Authorization: Bearer` header,
  `Cookie` / `Set-Cookie` headers, and message bodies.
- Request/response editor tab that decodes version, purpose, claims, footer and
  signature, with a **Pretty** view for readable claims and an **Edit (raw)**
  view that is signed/encrypted byte-for-byte (WYSIWYG).
- Signature verification and re-signing for `public` tokens across v1–v4
  (RSASSA-PSS, Ed25519, ECDSA P-384), validated against the official PASETO test
  vectors.
- Full `v4.local` decryption and encryption (XChaCha20 + BLAKE2b), implemented in
  pure Java and validated against the official vectors.
- Flexible key input: PASERK (`k1`/`k2`/`k3`/`k4`, public/secret/local), PEM
  (RSA / EC / Ed25519), raw hex, and 32-byte symmetric passphrases.
- Version and purpose selectors to emit any token type regardless of the
  intercepted token (supports purpose-confusion testing).
- Attack helpers: "keep original signature" tamper on edit, and footer stripping.
- Right-click **Decode PASETO** to dump a token's structure to the output log.

### Security / correctness
- All cryptography uses the JDK's own providers plus pure-Java XChaCha20/BLAKE2b;
  no third-party runtime dependencies, fully offline.
- HTTP message content is treated as untrusted; parsing never throws on malformed
  input.
- Clean unload via an `ExtensionUnloadingHandler` that deregisters all handlers.
