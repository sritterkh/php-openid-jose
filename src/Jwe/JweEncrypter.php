<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwe;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;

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
