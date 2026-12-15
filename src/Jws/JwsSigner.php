<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jws;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;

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
