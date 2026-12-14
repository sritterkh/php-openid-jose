# Changelog

All notable changes to `authwerk/jose` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Jwk` and `JwkSet` value objects with validation, RFC 7638 thumbprints, public key extraction and redacted debug output.
- Algorithm enums `SignatureAlgorithm`, `KeyEncryptionAlgorithm` and `ContentEncryptionAlgorithm`.
- `KeySelector` for type-, curve-, size- and usage-aware key selection.
- `JwsSigner`, `JwsVerifier`, `JweEncrypter`, `JweDecrypter`, `KeyGenerator` and `JoseProvider` contracts with
  policy-enforcing base classes.
- Strict compact serialization helpers `CompactJws`, `CompactJwe`, `TokenFormat`, `Base64Url` and `Json`.
