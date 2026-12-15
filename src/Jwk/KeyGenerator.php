<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;

/**
 * Generates fresh private keys, e.g. ephemeral DPoP keys (RFC 9449) or client keys for "private_key_jwt".
 *
 * Generated keys carry "use" and "alg" members restricting them to the requested algorithm, and a key ID
 * (the RFC 7638 thumbprint unless one is given).
 */
interface KeyGenerator
{
    /**
     * @throws JoseException
     */
    public function generateSigningKey(SignatureAlgorithm $algorithm, ?string $keyId = null): Jwk;

    /**
     * @throws JoseException
     */
    public function generateEncryptionKey(
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        ?string $keyId = null,
    ): Jwk;
}
