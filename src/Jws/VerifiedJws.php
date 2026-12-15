<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jws;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Serialization\Json;

/**
 * A JWS whose signature has been verified.
 */
final class VerifiedJws
{
    /**
     * @param array<string, mixed> $header
     */
    public function __construct(
        public readonly array $header,
        public readonly string $payload,
        public readonly SignatureAlgorithm $algorithm,
        public readonly Jwk $key,
    ) {}

    /**
     * Decodes the payload as a JSON object, e.g. a JWT claims set.
     *
     * @throws MalformedTokenException
     *
     * @return array<string, mixed>
     */
    public function claims(): array
    {
        return Json::decodeObject($this->payload);
    }
}
