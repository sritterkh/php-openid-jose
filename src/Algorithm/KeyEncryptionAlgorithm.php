<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Algorithm;

use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Jwk\KeyType;

/**
 * JWE key management algorithms supported by this library (RFC 7518 section 4, RFC 8037).
 *
 * Deliberately not supported: "RSA1_5" (padding oracle attacks) and "PBES2-*" (password-based, no use case in OAuth).
 */
enum KeyEncryptionAlgorithm: string
{
    case RsaOaep = 'RSA-OAEP';
    case RsaOaep256 = 'RSA-OAEP-256';
    case EcdhEs = 'ECDH-ES';
    case EcdhEsA128Kw = 'ECDH-ES+A128KW';
    case EcdhEsA192Kw = 'ECDH-ES+A192KW';
    case EcdhEsA256Kw = 'ECDH-ES+A256KW';
    case A128Kw = 'A128KW';
    case A192Kw = 'A192KW';
    case A256Kw = 'A256KW';
    case A128GcmKw = 'A128GCMKW';
    case A192GcmKw = 'A192GCMKW';
    case A256GcmKw = 'A256GCMKW';
    case Direct = 'dir';

    /**
     * Reads the "alg" member of a JWE header.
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
            throw new MalformedTokenException('The JWE header has no valid "alg" member.');
        }

        return self::tryFrom($name) ?? throw UnsupportedAlgorithmException::forName($name);
    }

    /**
     * @return non-empty-list<KeyType>
     */
    public function keyTypes(): array
    {
        return match ($this) {
            self::RsaOaep, self::RsaOaep256 => [KeyType::Rsa],
            self::EcdhEs, self::EcdhEsA128Kw, self::EcdhEsA192Kw, self::EcdhEsA256Kw => [KeyType::EllipticCurve, KeyType::OctetKeyPair],
            default => [KeyType::Octet],
        };
    }

    /**
     * Curves a key may use with this algorithm, or null if the key type has no curve.
     *
     * @return non-empty-list<string>|null
     */
    public function curves(): ?array
    {
        return match ($this) {
            self::EcdhEs, self::EcdhEsA128Kw, self::EcdhEsA192Kw, self::EcdhEsA256Kw => ['P-256', 'P-384', 'P-521', 'X25519', 'X448'],
            default => null,
        };
    }

    /**
     * The exact size in bits a symmetric key must have, or null if not applicable.
     * For "dir", the size is determined by the content encryption algorithm.
     */
    public function symmetricKeySize(): ?int
    {
        return match ($this) {
            self::A128Kw, self::A128GcmKw => 128,
            self::A192Kw, self::A192GcmKw => 192,
            self::A256Kw, self::A256GcmKw => 256,
            default => null,
        };
    }

    public function isSymmetric(): bool
    {
        return $this->keyTypes() === [KeyType::Octet];
    }
}
