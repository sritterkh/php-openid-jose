<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use Sritterkh\Jose\Exception\MalformedTokenException;

/**
 * Base64url encoding without padding (RFC 7515, section 2 and appendix C).
 */
final class Base64Url
{
    private function __construct() {}

    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Decodes strictly: padding, whitespace and characters outside the Base64url alphabet are rejected.
     *
     * @throws MalformedTokenException
     */
    public static function decode(string $encoded): string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/D', $encoded) !== 1 || \strlen($encoded) % 4 === 1) {
            throw new MalformedTokenException('The value is not valid Base64url without padding.');
        }

        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);
        if ($decoded === false) {
            throw new MalformedTokenException('The value is not valid Base64url without padding.'); // @codeCoverageIgnore
        }

        // Reject non-canonical encodings (unused trailing bits set), which would allow token malleability.
        if (self::encode($decoded) !== $encoded) {
            throw new MalformedTokenException('The value is not a canonical Base64url encoding.');
        }

        return $decoded;
    }
}
