<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

use ArrayIterator;
use Countable;
use IteratorAggregate;
use SensitiveParameter;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Json;
use Traversable;

/**
 * An immutable JWK Set (RFC 7517, section 5).
 *
 * @implements IteratorAggregate<int, Jwk>
 */
final class JwkSet implements IteratorAggregate, Countable
{
    /** @var list<Jwk> */
    private readonly array $keys;

    public function __construct(Jwk ...$keys)
    {
        $this->keys = array_values($keys);
    }

    /**
     * Creates a set from its JSON structure ({"keys": [...]}).
     *
     * Keys with unknown key types, missing required members or invalid values are skipped, as recommended by
     * RFC 7517 section 5, so that a single unusable key published by a server does not break all others.
     *
     * @param array<string, mixed> $set
     *
     * @throws InvalidKeyException if the structure itself is invalid
     */
    public static function fromArray(#[SensitiveParameter] array $set): self
    {
        $keys = $set['keys'] ?? null;
        if (!\is_array($keys) || !array_is_list($keys)) {
            throw new InvalidKeyException('A JWK Set must have a "keys" member containing an array.');
        }

        $parsed = [];
        foreach ($keys as $key) {
            if (!\is_array($key)) {
                continue;
            }
            try {
                /** @var array<string, mixed> $key */
                $parsed[] = Jwk::fromArray($key);
            } catch (InvalidKeyException) {
                continue;
            }
        }

        return new self(...$parsed);
    }

    /**
     * @throws InvalidKeyException
     */
    public static function fromJson(#[SensitiveParameter] string $json): self
    {
        try {
            return self::fromArray(Json::decodeObject($json));
        } catch (MalformedTokenException $e) {
            throw new InvalidKeyException('The JWK Set is not a valid JSON object.', 0, $e);
        }
    }

    /**
     * @return list<Jwk>
     */
    public function keys(): array
    {
        return $this->keys;
    }

    public function findByKeyId(string $keyId): ?Jwk
    {
        foreach ($this->keys as $key) {
            if ($key->keyId() === $keyId) {
                return $key;
            }
        }

        return null;
    }

    public function with(Jwk $key): self
    {
        return new self(...[...$this->keys, $key]);
    }

    /**
     * The public parts of all asymmetric keys, e.g. for a "jwks_uri" endpoint. Symmetric keys are omitted.
     */
    public function toPublic(): self
    {
        $public = [];
        foreach ($this->keys as $key) {
            if ($key->type !== KeyType::Octet) {
                $public[] = $key->toPublic();
            }
        }

        return new self(...$public);
    }

    /**
     * @return array{keys: list<array<string, mixed>>}
     */
    public function toArray(): array
    {
        return ['keys' => array_map(static fn(Jwk $key): array => $key->toArray(), $this->keys)];
    }

    public function count(): int
    {
        return \count($this->keys);
    }

    /**
     * @return Traversable<int, Jwk>
     */
    public function getIterator(): Traversable
    {
        return new ArrayIterator($this->keys);
    }
}
