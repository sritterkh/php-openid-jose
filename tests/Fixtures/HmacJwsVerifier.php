<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

use LogicException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jws\AbstractJwsVerifier;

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
