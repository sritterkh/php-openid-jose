<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Algorithm;

use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Jwk\KeyType;

/**
 * JWS signature and MAC algorithms supported by this library (RFC 7518 section 3, RFC 8037).
 *
 * "none" is deliberately not part of this enum: unsecured JWS can never be produced or accepted.
 */
enum SignatureAlgorithm: string
{
    case RS256 = 'RS256';
    case RS384 = 'RS384';
    case RS512 = 'RS512';
    case PS256 = 'PS256';
    case PS384 = 'PS384';
    case PS512 = 'PS512';
    case ES256 = 'ES256';
    case ES384 = 'ES384';
    case ES512 = 'ES512';
    case EdDSA = 'EdDSA';
    case Ed25519 = 'Ed25519';
    case HS256 = 'HS256';
    case HS384 = 'HS384';
    case HS512 = 'HS512';

    /**
     * Reads the "alg" member of a JOSE header.
     *
     * @param array<string, mixed> $header
     *
     * @throws MalformedTokenException      if "alg" is missing or not a string
     * @throws UnsupportedAlgorithmException if the algorithm is unknown or unsupported
     */
    public static function fromHeader(array $header): self
    {
        $name = $header['alg'] ?? null;
        if (!\is_string($name)) {
            throw new MalformedTokenException('The JOSE header has no valid "alg" member.');
        }

        return self::tryFrom($name) ?? throw UnsupportedAlgorithmException::forName($name);
    }

    public function keyType(): KeyType
    {
        return match ($this) {
            self::RS256, self::RS384, self::RS512, self::PS256, self::PS384, self::PS512 => KeyType::Rsa,
            self::ES256, self::ES384, self::ES512 => KeyType::EllipticCurve,
            self::EdDSA, self::Ed25519 => KeyType::OctetKeyPair,
            self::HS256, self::HS384, self::HS512 => KeyType::Octet,
        };
    }

    /**
     * Curves ("crv") a key must use with this algorithm, or null if the key type has no curve.
     *
     * @return non-empty-list<string>|null
     */
    public function curves(): ?array
    {
        return match ($this) {
            self::ES256 => ['P-256'],
            self::ES384 => ['P-384'],
            self::ES512 => ['P-521'],
            self::EdDSA => ['Ed25519', 'Ed448'],
            self::Ed25519 => ['Ed25519'],
            default => null,
        };
    }

    public function isSymmetric(): bool
    {
        return $this->keyType() === KeyType::Octet;
    }

    /**
     * The hash function used by OpenID Connect for "at_hash", "c_hash" and "s_hash" with this algorithm
     * (OpenID Connect Core 1.0, section 3.1.3.6). For EdDSA, Ed25519 (SHA-512) is assumed.
     *
     * @return 'sha256'|'sha384'|'sha512'
     */
    public function hashAlgorithm(): string
    {
        return match ($this) {
            self::RS256, self::PS256, self::ES256, self::HS256 => 'sha256',
            self::RS384, self::PS384, self::ES384, self::HS384 => 'sha384',
            self::RS512, self::PS512, self::ES512, self::HS512, self::EdDSA, self::Ed25519 => 'sha512',
        };
    }

    /**
     * Minimum key size in bits: 2048 for RSA (RFC 7518 section 3.3), the hash size for HMAC (section 3.2).
     * Null for curve-based algorithms, where the curve determines the size.
     */
    public function minimumKeySize(): ?int
    {
        return match ($this->keyType()) {
            KeyType::Rsa => 2048,
            KeyType::Octet => match ($this) {
                self::HS384 => 384,
                self::HS512 => 512,
                default => 256,
            },
            default => null,
        };
    }
}
