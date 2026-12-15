<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * The algorithm named in a JOSE header is unknown to this library or deliberately not supported (e.g. "none", "RSA1_5").
 */
final class UnsupportedAlgorithmException extends RuntimeException implements JoseException
{
    public static function forName(string $algorithm): self
    {
        return new self(\sprintf('The algorithm "%s" is not supported.', $algorithm));
    }
}
