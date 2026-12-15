<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Algorithm;

use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;

/**
 * JWE content encryption algorithms (RFC 7518 section 5).
 */
enum ContentEncryptionAlgorithm: string
{
    case A128CbcHs256 = 'A128CBC-HS256';
    case A192CbcHs384 = 'A192CBC-HS384';
    case A256CbcHs512 = 'A256CBC-HS512';
    case A128Gcm = 'A128GCM';
    case A192Gcm = 'A192GCM';
    case A256Gcm = 'A256GCM';

    /**
     * Reads the "enc" member of a JWE header.
     *
     * @param array<string, mixed> $header
     *
     * @throws MalformedTokenException      if "enc" is missing or not a string
     * @throws UnsupportedAlgorithmException if the algorithm is unknown or unsupported
     */
    public static function fromHeader(array $header): self
    {
        $name = $header['enc'] ?? null;
        if (!\is_string($name)) {
            throw new MalformedTokenException('The JWE header has no valid "enc" member.');
        }

        return self::tryFrom($name) ?? throw UnsupportedAlgorithmException::forName($name);
    }

    /**
     * Size in bits of the content encryption key (relevant for direct encryption with "dir").
     */
    public function keySize(): int
    {
        return match ($this) {
            self::A128Gcm => 128,
            self::A192Gcm => 192,
            self::A128CbcHs256, self::A256Gcm => 256,
            self::A192CbcHs384 => 384,
            self::A256CbcHs512 => 512,
        };
    }
}
