<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

/**
 * JSON Web Key types ("kty", RFC 7518 section 6.1 and RFC 8037).
 */
enum KeyType: string
{
    case Rsa = 'RSA';
    case EllipticCurve = 'EC';
    case OctetKeyPair = 'OKP';
    case Octet = 'oct';

    /**
     * Members that must be present in a key of this type (RFC 7518 section 6, RFC 8037 section 2).
     *
     * @return non-empty-list<string>
     */
    public function requiredMembers(): array
    {
        return match ($this) {
            self::Rsa => ['n', 'e'],
            self::EllipticCurve => ['crv', 'x', 'y'],
            self::OctetKeyPair => ['crv', 'x'],
            self::Octet => ['k'],
        };
    }

    /**
     * Members that carry private or secret key material and must never be published.
     *
     * @return non-empty-list<string>
     */
    public function privateMembers(): array
    {
        return match ($this) {
            self::Rsa => ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'],
            self::EllipticCurve, self::OctetKeyPair => ['d'],
            self::Octet => ['k'],
        };
    }
}
