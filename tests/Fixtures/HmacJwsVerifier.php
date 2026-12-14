<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Fixtures;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jws\AbstractJwsVerifier;
use LogicException;

/**
 * Minimal backend for testing {@see AbstractJwsVerifier} without a JOSE library. Supports HS* only and records
 * which keys were tried.
 */
final class HmacJwsVerifier extends AbstractJwsVerifier
{
    /** @var list<Jwk> */
    public array $triedKeys = [];

    protected function verifySignature(string $signingInput, string $signature, Jwk $key, SignatureAlgorithm $algorithm): bool
    {
        $this->triedKeys[] = $key;
        $secret = $key->decodedMember('k') ?? throw new LogicException('HMAC keys always have a "k" member.');

        return hash_equals(hash_hmac($algorithm->hashAlgorithm(), $signingInput, $secret, true), $signature);
    }
}
