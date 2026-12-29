# Changelog

All notable changes to `sritterkh/jose` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-29

No changes; released together with the other packages of php-openid.

## [1.1.0] - 2026-12-29

No changes; released together with the other packages of php-openid.

## [1.0.0] - 2026-12-28

First stable release.

### Added

- `Jwk` and `JwkSet` value objects with validation, RFC 7638 thumbprints, public key extraction and redacted debug
  output.
- Algorithm enums `SignatureAlgorithm`, `KeyEncryptionAlgorithm` and `ContentEncryptionAlgorithm`.
- `KeySelector` for type-, curve-, size- and usage-aware key selection.
- Contracts `JwsSigner`, `JwsVerifier`, `JweEncrypter`, `JweDecrypter`, `KeyGenerator` and `JoseProvider` with
  policy-enforcing base classes.
- Strict compact serialization: `CompactJws`, `CompactJwe`, `TokenFormat`, `Base64Url`, `Json`.
- `PemImporter` for PEM-encoded RSA, EC and Ed25519/X25519 keys, encrypted private keys, X.509 certificates and
  key + certificate bundles (`x5c`, `x5t`, `x5t#S256`).

[1.0.0]: https://github.com/sritterkh/php-openid/releases/tag/v1.0.0
