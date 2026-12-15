<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwe;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;

/**
 * The result of a successful JWE decryption.
 */
final class DecryptedJwe
{
    /**
     * @param array<string, mixed> $header
     */
    public function __construct(
        public readonly array $header,
        public readonly string $plaintext,
        public readonly KeyEncryptionAlgorithm $algorithm,
        public readonly ContentEncryptionAlgorithm $contentAlgorithm,
        public readonly Jwk $key,
    ) {}

    /**
     * Whether the plaintext is a nested JWT ("cty": "JWT", RFC 7519 section 5.2), e.g. a signed ID token.
     */
    public function isNestedJwt(): bool
    {
        $cty = $this->header['cty'] ?? null;

        return \is_string($cty) && strtoupper($cty) === 'JWT';
    }
}
