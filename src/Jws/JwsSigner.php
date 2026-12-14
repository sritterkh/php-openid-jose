<?php

declare(strict_types=1);

namespace Authwerk\Jose\Jws;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Jwk\Jwk;

/**
 * Creates JWS in compact serialization.
 */
interface JwsSigner
{
    /**
     * Signs the payload. The "alg" header is set from $algorithm, "kid" from the key unless given in $header.
     *
     * @param string               $payload raw payload bytes, usually a JSON-encoded claims set
     * @param array<string, mixed> $header  additional protected header parameters, e.g. ["typ" => "dpop+jwt"]
     *
     * @throws InvalidKeyException if the key is not a private key suitable for the algorithm
     * @throws JoseException       on any other failure
     */
    public function sign(string $payload, Jwk $key, SignatureAlgorithm $algorithm, array $header = []): string;
}
