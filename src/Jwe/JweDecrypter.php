<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwe;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\AlgorithmNotAllowedException;
use Sritterkh\Jose\Exception\DecryptionFailedException;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Exception\UnsupportedCriticalHeaderException;
use Sritterkh\Jose\Jwk\JwkSet;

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
