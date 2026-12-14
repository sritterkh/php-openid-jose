<?php

declare(strict_types=1);

namespace Authwerk\Jose\Jws;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\AlgorithmNotAllowedException;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Exception\MalformedTokenException;
use Authwerk\Jose\Exception\SignatureVerificationFailedException;
use Authwerk\Jose\Exception\UnsupportedAlgorithmException;
use Authwerk\Jose\Exception\UnsupportedCriticalHeaderException;
use Authwerk\Jose\Jwk\JwkSet;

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
