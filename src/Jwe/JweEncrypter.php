<?php

declare(strict_types=1);

namespace Authwerk\Jose\Jwe;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Jwk\Jwk;

/**
 * Creates JWE in compact serialization for a single recipient.
 */
interface JweEncrypter
{
    /**
     * @param array<string, mixed> $header additional protected header parameters, e.g. ["cty" => "JWT"] for nested JWTs
     *
     * @throws InvalidKeyException if the key is not suitable for the algorithms
     * @throws JoseException       on any other failure
     */
    public function encrypt(
        string $plaintext,
        Jwk $recipientKey,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        array $header = [],
    ): string;
}
