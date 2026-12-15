# sritterkh/jose

**Backend-independent JOSE contracts for PHP: JWK, JWS and JWE interfaces, algorithm policies and secure key selection.**

[![CI](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-oauth-oidc/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/sritterkh/php-oauth-oidc/graph/badge.svg?flag=jose)](https://codecov.io/gh/sritterkh/php-oauth-oidc?flags[0]=jose)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-oauth-oidc/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/jose.svg)](https://packagist.org/packages/sritterkh/jose)
[![Downloads](https://img.shields.io/packagist/dt/sritterkh/jose.svg)](https://packagist.org/packages/sritterkh/jose)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/jose/php.svg)](https://packagist.org/packages/sritterkh/jose)
[![License](https://img.shields.io/packagist/l/sritterkh/jose.svg)](LICENSE)

Part of [php-oauth-oidc](https://github.com/sritterkh/php-oauth-oidc). This package defines *what* the OAuth and OpenID Connect
layers need from JOSE and implements all security-relevant policy once — independent of the cryptographic backend.
For a ready-to-use backend, install [`sritterkh/jose-web-token`](https://github.com/sritterkh/php-jose-web-token).

> [!NOTE]
> This is a read-only split of the php-oauth-oidc monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-oauth-oidc).

## Installation

```bash
composer require sritterkh/jose sritterkh/jose-web-token
```

## Features

- Immutable, validated `Jwk` and `JwkSet` value objects (RFC 7517) with RFC 7638 thumbprints, public key extraction
  and redacted debug output
- Algorithm enums for signatures, key management and content encryption (RFC 7518, RFC 8037) — `none`, `RSA1_5` and
  `PBES2` are deliberately not representable
- `KeySelector`: picks only keys whose type, curve, size, `use`, `alg` and `key_ops` permit the operation, which rules
  out algorithm confusion attacks by construction
- Base classes for signers, verifiers, encrypters and decrypters that enforce the policy (allow-listed algorithms,
  `crit` handling, no compression, key selection); backends implement only the cryptographic primitive
- Strict compact serialization parsing (canonical Base64url, JSON objects only)

## Usage

```php
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;

$jose = new WebTokenJoseProvider();

// Sign, e.g. a client assertion for private_key_jwt
$key = $jose->keyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
$token = $jose->signer()->sign(json_encode($claims), $key, SignatureAlgorithm::ES256, ['typ' => 'JWT']);

// Publish the public key, e.g. in your jwks_uri
$jwks = (new JwkSet($key))->toPublic()->toArray();

// Verify, e.g. an ID token. The caller always states which algorithms are acceptable.
$providerKeys = JwkSet::fromJson($jwksJsonFromProvider);
try {
    $verified = $jose->verifier()->verify($idToken, $providerKeys, [SignatureAlgorithm::RS256, SignatureAlgorithm::PS256]);
    $claims = $verified->claims(); // signature verified – claims still need validation (iss, aud, exp, ...)
} catch (KeyNotFoundException) {
    // The provider may have rotated its keys: refresh the JWK Set once and retry.
}
```

All exceptions implement `Sritterkh\Jose\Exception\JoseException`.

## Writing a backend

Extend `AbstractJwsSigner`, `AbstractJwsVerifier`, `AbstractJweEncrypter` and `AbstractJweDecrypter` and implement the
single abstract method of each; expose them through a `JoseProvider`. The base classes are `final` in their public
methods, so a backend cannot weaken the security policy.

## License

MIT, see [LICENSE](LICENSE).
