<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * The algorithm of a JOSE object is supported, but not in the list of algorithms the caller allowed.
 *
 * This is the defence against algorithm substitution attacks: callers always state which algorithms they accept.
 */
final class AlgorithmNotAllowedException extends RuntimeException implements JoseException
{
    /**
     * @param list<string> $allowed
     */
    public static function create(string $algorithm, array $allowed): self
    {
        return new self(\sprintf(
            'The algorithm "%s" is not allowed. Allowed algorithms: %s.',
            $algorithm,
            $allowed === [] ? '(none)' : implode(', ', $allowed),
        ));
    }
}
