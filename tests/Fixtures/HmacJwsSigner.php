<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

use LogicException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jws\AbstractJwsSigner;

/**
 * Minimal backend for testing {@see AbstractJwsSigner} without a JOSE library. Supports HS* only.
 */
final class HmacJwsSigner extends AbstractJwsSigner
{
    protected function createSignature(string $signingInput, Jwk $key, SignatureAlgorithm $algorithm): string
    {
        $secret = $key->decodedMember('k') ?? throw new LogicException('HMAC keys always have a "k" member.');

        return hash_hmac($algorithm->hashAlgorithm(), $signingInput, $secret, true);
    }
}
