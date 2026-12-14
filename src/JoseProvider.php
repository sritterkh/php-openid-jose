<?php

declare(strict_types=1);

namespace Authwerk\Jose;

use Authwerk\Jose\Jwe\JweDecrypter;
use Authwerk\Jose\Jwe\JweEncrypter;
use Authwerk\Jose\Jwk\KeyGenerator;
use Authwerk\Jose\Jws\JwsSigner;
use Authwerk\Jose\Jws\JwsVerifier;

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
