<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jws;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\AlgorithmNotAllowedException;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\SignatureVerificationFailedException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Exception\UnsupportedCriticalHeaderException;
use Sritterkh\Jose\Jwk\JwkSet;

/**
 * Verifies JWS in compact serialization.
 *
 * Verification only covers the cryptographic signature. Validating claims such as "exp", "iss" or "aud" is the
 * responsibility of the protocol layer.
 */
interface JwsVerifier
{
    /**
     * @param list<SignatureAlgorithm> $allowedAlgorithms the algorithms the caller accepts; must not be empty
     * @param list<string>             $understoodCriticalParameters "crit" header parameters the caller processes
     *
     * @throws MalformedTokenException
     * @throws UnsupportedAlgorithmException
     * @throws AlgorithmNotAllowedException
     * @throws UnsupportedCriticalHeaderException
     * @throws KeyNotFoundException                 if no key of the set qualifies (callers may refresh the set once)
     * @throws SignatureVerificationFailedException
     * @throws JoseException                        on any other failure
     */
    public function verify(
        string $token,
        JwkSet $keys,
        array $allowedAlgorithms,
        array $understoodCriticalParameters = [],
    ): VerifiedJws;
}
