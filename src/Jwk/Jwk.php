<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

use SensitiveParameter;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\Json;

/**
 * An immutable JSON Web Key (RFC 7517).
 *
 * The key is validated on construction: the key type must be known, all required members must be present and every
 * Base64url-encoded member must be well-formed. Private members are hidden from var_dump() and print_r().
 */
final class Jwk
{
    /** Members that are Base64url-encoded binary values. */
    private const BINARY_MEMBERS = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'x', 'y', 'k'];

    /** Members that must be strings if present. */
    private const STRING_MEMBERS = ['kid', 'use', 'alg', 'crv', 'x5u', 'x5t', 'x5t#S256'];

    public readonly KeyType $type;

    /** @var array<string, mixed> */
    private readonly array $parameters;

    /**
     * @param array<string, mixed> $parameters
     *
     * @throws InvalidKeyException
     */
    private function __construct(#[SensitiveParameter] array $parameters)
    {
        $kty = $parameters['kty'] ?? null;
        if (!\is_string($kty)) {
            throw new InvalidKeyException('The JWK has no valid "kty" member.');
        }

        $type = KeyType::tryFrom($kty) ?? throw new InvalidKeyException(\sprintf('The key type "%s" is not supported.', $kty));

        foreach ($type->requiredMembers() as $member) {
            if (!\array_key_exists($member, $parameters)) {
                throw new InvalidKeyException(\sprintf('The JWK of type "%s" lacks the required member "%s".', $kty, $member));
            }
        }

        foreach (self::STRING_MEMBERS as $member) {
            if (\array_key_exists($member, $parameters) && !\is_string($parameters[$member])) {
                throw new InvalidKeyException(\sprintf('The JWK member "%s" must be a string.', $member));
            }
        }

        foreach (self::BINARY_MEMBERS as $member) {
            if (!\array_key_exists($member, $parameters)) {
                continue;
            }
            $value = $parameters[$member];
            if (!\is_string($value) || $value === '') {
                throw new InvalidKeyException(\sprintf('The JWK member "%s" must be a non-empty Base64url string.', $member));
            }
            try {
                Base64Url::decode($value);
            } catch (MalformedTokenException $e) {
                throw new InvalidKeyException(\sprintf('The JWK member "%s" is not valid Base64url.', $member), 0, $e);
            }
        }

        if (\array_key_exists('key_ops', $parameters)) {
            $ops = $parameters['key_ops'];
            if (!\is_array($ops) || !array_is_list($ops) || array_filter($ops, is_string(...)) !== $ops) {
                throw new InvalidKeyException('The JWK member "key_ops" must be a list of strings.');
            }
        }

        $this->type = $type;
        $this->parameters = $parameters;
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @throws InvalidKeyException
     */
    public static function fromArray(#[SensitiveParameter] array $parameters): self
    {
        return new self($parameters);
    }

    /**
     * @throws InvalidKeyException
     */
    public static function fromJson(#[SensitiveParameter] string $json): self
    {
        try {
            return new self(Json::decodeObject($json));
        } catch (MalformedTokenException $e) {
            throw new InvalidKeyException('The JWK is not a valid JSON object.', 0, $e);
        }
    }

    public function keyId(): ?string
    {
        return $this->stringParameter('kid');
    }

    /**
     * Intended use ("use"): "sig", "enc" or null if not restricted.
     */
    public function use(): ?string
    {
        return $this->stringParameter('use');
    }

    public function algorithm(): ?string
    {
        return $this->stringParameter('alg');
    }

    public function curve(): ?string
    {
        return $this->stringParameter('crv');
    }

    /**
     * Permitted operations ("key_ops"), or null if not restricted.
     *
     * @return list<string>|null
     */
    public function operations(): ?array
    {
        /** @var list<string>|null validated in the constructor */
        return $this->parameters['key_ops'] ?? null;
    }

    public function has(string $member): bool
    {
        return \array_key_exists($member, $this->parameters);
    }

    /**
     * The decoded bytes of a Base64url-encoded member (e.g. "k", "n", "x"), or null if the member is absent.
     *
     * @throws InvalidKeyException if the member is not one of the binary members defined by RFC 7518 / RFC 8037
     */
    public function decodedMember(string $member): ?string
    {
        if (!\in_array($member, self::BINARY_MEMBERS, true)) {
            throw new InvalidKeyException(\sprintf('The JWK member "%s" is not a Base64url-encoded binary member.', $member));
        }

        $value = $this->stringParameter($member);

        return $value === null ? null : Base64Url::decode($value);
    }

    /**
     * Whether the key contains private or secret material. Symmetric ("oct") keys are always private.
     */
    public function isPrivate(): bool
    {
        return $this->type === KeyType::Octet || $this->has('d');
    }

    /**
     * Key size in bits: the modulus length for RSA, the key length for "oct", the curve size for EC and OKP keys.
     */
    public function size(): int
    {
        return match ($this->type) {
            KeyType::Rsa => self::bitLength(Base64Url::decode($this->requireString('n'))),
            KeyType::Octet => \strlen(Base64Url::decode($this->requireString('k'))) * 8,
            KeyType::EllipticCurve, KeyType::OctetKeyPair => match ($this->curve()) {
                'P-256', 'X25519', 'Ed25519' => 256,
                'P-384' => 384,
                'X448', 'Ed448' => 448,
                'P-521' => 521,
                default => 0,
            },
        };
    }

    /**
     * Returns the public part of this key, e.g. for publishing in a "jwks_uri".
     *
     * @throws InvalidKeyException for symmetric keys, which have no public part
     */
    public function toPublic(): self
    {
        if ($this->type === KeyType::Octet) {
            throw new InvalidKeyException('A symmetric key has no public representation.');
        }

        return new self(array_diff_key($this->parameters, array_flip($this->type->privateMembers())));
    }

    /**
     * Returns a copy with the given key ID.
     */
    public function withKeyId(string $keyId): self
    {
        return new self(['kid' => $keyId] + $this->parameters);
    }

    /**
     * JWK Thumbprint (RFC 7638; RFC 8037 section 2 for OKP keys), Base64url-encoded.
     *
     * @param 'sha256'|'sha384'|'sha512' $hashAlgorithm
     */
    public function thumbprint(string $hashAlgorithm = 'sha256'): string
    {
        $members = match ($this->type) {
            KeyType::Rsa => ['e', 'kty', 'n'],
            KeyType::EllipticCurve => ['crv', 'kty', 'x', 'y'],
            KeyType::OctetKeyPair => ['crv', 'kty', 'x'],
            KeyType::Octet => ['k', 'kty'],
        };

        $canonical = [];
        foreach ($members as $member) {
            $canonical[$member] = $this->requireString($member);
        }

        return Base64Url::encode(hash($hashAlgorithm, Json::encode($canonical), true));
    }

    /**
     * All members including private key material. Handle the result as a secret.
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return $this->parameters;
    }

    /**
     * Hides private key material from var_dump() and similar debugging output.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $redacted = $this->parameters;
        foreach ($this->type->privateMembers() as $member) {
            if (\array_key_exists($member, $redacted)) {
                $redacted[$member] = '***';
            }
        }

        return $redacted;
    }

    private function stringParameter(string $member): ?string
    {
        $value = $this->parameters[$member] ?? null;

        return \is_string($value) ? $value : null;
    }

    private function requireString(string $member): string
    {
        $value = $this->parameters[$member] ?? null;
        \assert(\is_string($value), 'Required members are validated in the constructor.');

        return $value;
    }

    private static function bitLength(string $bigEndian): int
    {
        $trimmed = ltrim($bigEndian, "\0");
        if ($trimmed === '') {
            return 0;
        }

        return (\strlen($trimmed) - 1) * 8 + \strlen(decbin(\ord($trimmed[0])));
    }
}
