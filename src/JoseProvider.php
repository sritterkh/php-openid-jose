<?php

declare(strict_types=1);

namespace Sritterkh\Jose;

use Sritterkh\Jose\Jwe\JweDecrypter;
use Sritterkh\Jose\Jwe\JweEncrypter;
use Sritterkh\Jose\Jwk\KeyGenerator;
use Sritterkh\Jose\Jws\JwsSigner;
use Sritterkh\Jose\Jws\JwsVerifier;

/**
 * Entry point to a JOSE backend. Higher layers depend on this interface only, never on a concrete backend.
 */
interface JoseProvider
{
    public function signer(): JwsSigner;

    public function verifier(): JwsVerifier;

    public function encrypter(): JweEncrypter;

    public function decrypter(): JweDecrypter;

    public function keyGenerator(): KeyGenerator;
}
