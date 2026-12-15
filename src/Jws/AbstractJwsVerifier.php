<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jws;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\AlgorithmNotAllowedException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Exception\SignatureVerificationFailedException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\Jose\Serialization\Header;

/**
 * Implements the security policy of {@see JwsVerifier}; backends only provide the signature check primitive.
 *
 * Order of checks: syntax, algorithm known, algorithm allowed, critical headers, key selection, signature.
 * Keeping this logic here means it is implemented and tested once, independent of the cryptographic backend.
 */
abstract class AbstractJwsVerifier implements JwsVerifier
{
    final public function verify(
        string $token,
        JwkSet $keys,
        array $allowedAlgorithms,
        array $understoodCriticalParameters = [],
    ): VerifiedJws {
        $jws = CompactJws::fromString($token);
        $algorithm = SignatureAlgorithm::fromHeader($jws->header);

        if (!\in_array($algorithm, $allowedAlgorithms, true)) {
            throw AlgorithmNotAllowedException::create(
                $algorithm->value,
                array_map(static fn(SignatureAlgorithm $allowed): string => $allowed->value, $allowedAlgorithms),
            );
        }

        Header::assertCriticalParametersUnderstood($jws->header, $understoodCriticalParameters);

        $candidates = KeySelector::forVerification($keys, $algorithm, $jws->keyId());
        if ($candidates === []) {
            throw KeyNotFoundException::forKeyId($jws->keyId(), $algorithm->value);
        }

        foreach ($candidates as $key) {
            if ($this->verifySignature($jws->signingInput(), $jws->signature, $key, $algorithm)) {
                return new VerifiedJws($jws->header, $jws->payload, $algorithm, $key);
            }
        }

        throw new SignatureVerificationFailedException('The JWS signature is invalid.');
    }

    /**
     * Checks the raw signature or MAC. Must compare in constant time and return false (not throw) on mismatch.
     */
    abstract protected function verifySignature(string $signingInput, string $signature, Jwk $key, SignatureAlgorithm $algorithm): bool;
}
