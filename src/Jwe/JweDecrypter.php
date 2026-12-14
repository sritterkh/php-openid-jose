<?php

declare(strict_types=1);

namespace Authwerk\Jose\Jwe;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Exception\AlgorithmNotAllowedException;
use Authwerk\Jose\Exception\DecryptionFailedException;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Exception\MalformedTokenException;
use Authwerk\Jose\Exception\UnsupportedAlgorithmException;
use Authwerk\Jose\Exception\UnsupportedCriticalHeaderException;
use Authwerk\Jose\Jwk\JwkSet;

/**
 * Decrypts JWE in compact serialization.
 */
interface JweDecrypter
{
    /**
     * @param list<KeyEncryptionAlgorithm>     $allowedAlgorithms
     * @param list<ContentEncryptionAlgorithm> $allowedContentAlgorithms
     * @param list<string>                     $understoodCriticalParameters
     *
     * @throws MalformedTokenException
     * @throws UnsupportedAlgorithmException
     * @throws AlgorithmNotAllowedException
     * @throws UnsupportedCriticalHeaderException
     * @throws KeyNotFoundException
     * @throws DecryptionFailedException
     * @throws JoseException                      on any other failure
     */
    public function decrypt(
        string $token,
        JwkSet $keys,
        array $allowedAlgorithms,
        array $allowedContentAlgorithms,
        array $understoodCriticalParameters = [],
    ): DecryptedJwe;
}
