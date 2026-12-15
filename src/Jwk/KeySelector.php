<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

use Closure;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;

/**
 * Selects the keys of a JWK Set that may be used for an operation with a given algorithm.
 *
 * A key qualifies only if its type, curve and size fit the algorithm and its "use", "alg" and "key_ops" members
 * (if present) permit the operation. This prevents key confusion, e.g. verifying an HMAC with an RSA public key.
 * If a key ID is given, only keys with exactly that ID qualify; there is no fallback to other keys.
 */
final class KeySelector
{
    private function __construct() {}

    /**
     * @return list<Jwk>
     */
    public static function forVerification(JwkSet $keys, SignatureAlgorithm $algorithm, ?string $keyId = null): array
    {
        return self::select(
            $keys,
            $keyId,
            static fn(Jwk $key): bool => self::fitsSignatureAlgorithm($key, $algorithm)
                && self::permits($key, 'sig', $algorithm->value, ['verify']),
        );
    }

    /**
     * @return list<Jwk>
     */
    public static function forSigning(JwkSet $keys, SignatureAlgorithm $algorithm, ?string $keyId = null): array
    {
        return self::select(
            $keys,
            $keyId,
            static fn(Jwk $key): bool => $key->isPrivate()
                && self::fitsSignatureAlgorithm($key, $algorithm)
                && self::permits($key, 'sig', $algorithm->value, ['sign']),
        );
    }

    /**
     * @return list<Jwk>
     */
    public static function forEncryption(
        JwkSet $keys,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        ?string $keyId = null,
    ): array {
        return self::select(
            $keys,
            $keyId,
            static fn(Jwk $key): bool => self::fitsKeyEncryptionAlgorithm($key, $algorithm, $contentAlgorithm)
                && self::permits($key, 'enc', $algorithm->value, ['encrypt', 'wrapKey', 'deriveKey']),
        );
    }

    /**
     * @return list<Jwk>
     */
    public static function forDecryption(
        JwkSet $keys,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        ?string $keyId = null,
    ): array {
        return self::select(
            $keys,
            $keyId,
            static fn(Jwk $key): bool => $key->isPrivate()
                && self::fitsKeyEncryptionAlgorithm($key, $algorithm, $contentAlgorithm)
                && self::permits($key, 'enc', $algorithm->value, ['decrypt', 'unwrapKey', 'deriveKey']),
        );
    }

    public static function fitsSignatureAlgorithm(Jwk $key, SignatureAlgorithm $algorithm): bool
    {
        if ($key->type !== $algorithm->keyType()) {
            return false;
        }

        $curves = $algorithm->curves();
        if ($curves !== null && !\in_array($key->curve(), $curves, true)) {
            return false;
        }

        $minimumSize = $algorithm->minimumKeySize();

        return $minimumSize === null || $key->size() >= $minimumSize;
    }

    public static function fitsKeyEncryptionAlgorithm(
        Jwk $key,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
    ): bool {
        if (!\in_array($key->type, $algorithm->keyTypes(), true)) {
            return false;
        }

        $curves = $algorithm->curves();
        if ($curves !== null && !\in_array($key->curve(), $curves, true)) {
            return false;
        }

        return match (true) {
            $algorithm === KeyEncryptionAlgorithm::Direct => $key->size() === $contentAlgorithm->keySize(),
            $algorithm->symmetricKeySize() !== null => $key->size() === $algorithm->symmetricKeySize(),
            $key->type === KeyType::Rsa => $key->size() >= 2048,
            default => true,
        };
    }

    /**
     * @param Closure(Jwk): bool $predicate
     *
     * @return list<Jwk>
     */
    private static function select(JwkSet $keys, ?string $keyId, Closure $predicate): array
    {
        $selected = [];
        foreach ($keys as $key) {
            if ($keyId !== null && $key->keyId() !== $keyId) {
                continue;
            }
            if ($predicate($key)) {
                $selected[] = $key;
            }
        }

        return $selected;
    }

    /**
     * @param non-empty-list<string> $operations operations of which at least one must be permitted by "key_ops"
     */
    private static function permits(Jwk $key, string $use, string $algorithm, array $operations): bool
    {
        if ($key->use() !== null && $key->use() !== $use) {
            return false;
        }

        if ($key->algorithm() !== null && $key->algorithm() !== $algorithm) {
            return false;
        }

        $permitted = $key->operations();

        return $permitted === null || array_intersect($operations, $permitted) !== [];
    }
}
