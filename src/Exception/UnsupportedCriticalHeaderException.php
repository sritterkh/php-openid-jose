<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * The JOSE header lists a "crit" (critical) extension that is not understood (RFC 7515, section 4.1.11).
 */
final class UnsupportedCriticalHeaderException extends RuntimeException implements JoseException
{
    /**
     * @param list<string> $parameters
     */
    public static function forParameters(array $parameters): self
    {
        return new self(\sprintf('Unsupported critical header parameter(s): %s.', implode(', ', $parameters)));
    }
}
