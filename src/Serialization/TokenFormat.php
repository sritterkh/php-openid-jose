<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use Sritterkh\Jose\Exception\MalformedTokenException;

/**
 * Distinguishes compact JWS from compact JWE, e.g. to detect encrypted (nested) ID tokens.
 */
enum TokenFormat
{
    case Jws;
    case Jwe;

    /**
     * Detects the format by the number of segments. The token is not validated otherwise.
     *
     * @throws MalformedTokenException if the token is neither a compact JWS nor a compact JWE
     */
    public static function detect(string $token): self
    {
        return match (substr_count($token, '.')) {
            2 => self::Jws,
            4 => self::Jwe,
            default => throw new MalformedTokenException('The value is neither a compact JWS nor a compact JWE.'),
        };
    }
}
