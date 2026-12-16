<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedCriticalHeaderException;

/**
 * Validation rules for JOSE header parameters shared by JWS and JWE (RFC 7515 section 4.1, RFC 7516 section 4.1).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class Header
{
    /** Parameters that must be strings if present. */
    private const STRING_PARAMETERS = ['alg', 'enc', 'kid', 'typ', 'cty', 'jku', 'x5u', 'x5t', 'x5t#S256', 'zip'];

    private function __construct() {}

    /**
     * @param array<string, mixed> $header
     *
     * @throws MalformedTokenException
     */
    public static function assertWellFormed(array $header): void
    {
        foreach (self::STRING_PARAMETERS as $parameter) {
            if (\array_key_exists($parameter, $header) && !\is_string($header[$parameter])) {
                throw new MalformedTokenException(\sprintf('The header parameter "%s" must be a string.', $parameter));
            }
        }

        if (\array_key_exists('crit', $header)) {
            $crit = $header['crit'];
            if (!\is_array($crit) || $crit === [] || !array_is_list($crit)) {
                throw new MalformedTokenException('The header parameter "crit" must be a non-empty array.');
            }
            foreach ($crit as $name) {
                if (!\is_string($name) || !\array_key_exists($name, $header)) {
                    throw new MalformedTokenException('Every "crit" entry must name a parameter present in the header.');
                }
            }
        }
    }

    /**
     * Rejects headers whose "crit" list contains parameters the caller does not understand (RFC 7515 section 4.1.11).
     *
     * @param array<string, mixed> $header      a header that passed {@see assertWellFormed()}
     * @param list<string>         $understood  extension parameters the caller processes
     *
     * @throws UnsupportedCriticalHeaderException
     */
    public static function assertCriticalParametersUnderstood(array $header, array $understood = []): void
    {
        /** @var list<string> $critical */
        $critical = $header['crit'] ?? [];
        $unsupported = array_values(array_diff($critical, $understood));
        if ($unsupported !== []) {
            throw UnsupportedCriticalHeaderException::forParameters($unsupported);
        }
    }

    /**
     * @param array<string, mixed> $header a header that passed {@see assertWellFormed()}
     */
    public static function keyId(array $header): ?string
    {
        $kid = $header['kid'] ?? null;

        return \is_string($kid) ? $kid : null;
    }
}
