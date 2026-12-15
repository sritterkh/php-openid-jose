<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * No key in the given JWK Set is suitable for the requested operation.
 *
 * Callers that fetch keys from a remote "jwks_uri" typically react by refreshing the key set once.
 */
final class KeyNotFoundException extends RuntimeException implements JoseException
{
    public static function forKeyId(?string $keyId, string $algorithm): self
    {
        return new self($keyId === null
            ? \sprintf('No key suitable for algorithm "%s" was found.', $algorithm)
            : \sprintf('No key with key ID "%s" suitable for algorithm "%s" was found.', $keyId, $algorithm));
    }
}
