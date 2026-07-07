# Contributing

Thanks for your interest in improving PASETO Tokens.

## Building

```bash
./gradlew jar
# -> build/libs/paseto-tokens.jar
```

Requires JDK 21 (Burp supports extensions built with Java 21 or lower; Ed25519
needs Java 15+). The Montoya API is resolved from Maven Central as a
`compileOnly` dependency and is provided by Burp at runtime.

## Loading in Burp

Extensions → Installed → Add → Extension type **Java** → select
`build/libs/paseto-tokens.jar`.

## Verifying cryptographic correctness

The signing/verification and `v4.local` encryption logic is validated against the
official PASETO test vectors. See `verification/` and the "Cryptographic
correctness" section of the README to reproduce.

## Guidelines

- Keep the extension dependency-free at runtime (JDK + the bundled pure-Java
  primitives). New cryptographic code must be validated against official vectors.
- Treat all HTTP message content as untrusted: parsing must never throw on
  malformed input.
- Keep slow work off the Swing Event Dispatch Thread and release resources in the
  unload handler.
- Match the existing code style (clear names, small methods, Javadoc on public
  types).

## Reporting issues

Please include the PASETO version/purpose, a minimal (non-sensitive) token that
reproduces the problem, and the observed vs expected behaviour.
