<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwe;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\AlgorithmNotAllowedException;
use Sritterkh\Jose\Exception\DecryptionFailedException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\CompactJwe;
use Sritterkh\Jose\Serialization\Header;

/**
 * Implements the security policy of {@see JweDecrypter}; backends only provide the decryption primitive.
 */
abstract class AbstractJweDecrypter implements JweDecrypter
{
    final public function decrypt(
        string $token,
        JwkSet $keys,
        array $allowedAlgorithms,
        array $allowedContentAlgorithms,
        array $understoodCriticalParameters = [],
    ): DecryptedJwe {
        $jwe = CompactJwe::fromString($token);
        $algorithm = KeyEncryptionAlgorithm::fromHeader($jwe->header);
        $contentAlgorithm = ContentEncryptionAlgorithm::fromHeader($jwe->header);

        if (!\in_array($algorithm, $allowedAlgorithms, true)) {
            throw AlgorithmNotAllowedException::create(
                $algorithm->value,
                array_map(static fn(KeyEncryptionAlgorithm $allowed): string => $allowed->value, $allowedAlgorithms),
            );
        }
        if (!\in_array($contentAlgorithm, $allowedContentAlgorithms, true)) {
            throw AlgorithmNotAllowedException::create(
                $contentAlgorithm->value,
                array_map(static fn(ContentEncryptionAlgorithm $allowed): string => $allowed->value, $allowedContentAlgorithms),
            );
        }

        if (\array_key_exists('zip', $jwe->header)) {
            // Compression enables size-based side channels and decompression bombs; it has no use in OAuth/OIDC.
            throw new DecryptionFailedException('Compressed JWE ("zip" header) are not supported.');
        }

        Header::assertCriticalParametersUnderstood($jwe->header, $understoodCriticalParameters);

        $candidates = KeySelector::forDecryption($keys, $algorithm, $contentAlgorithm, $jwe->keyId());
        if ($candidates === []) {
            throw KeyNotFoundException::forKeyId($jwe->keyId(), $algorithm->value);
        }

        foreach ($candidates as $key) {
            $plaintext = $this->decryptWithKey($jwe->token, $key, $algorithm, $contentAlgorithm);
            if ($plaintext !== null) {
                return new DecryptedJwe($jwe->header, $plaintext, $algorithm, $contentAlgorithm, $key);
            }
        }

        throw new DecryptionFailedException('The JWE could not be decrypted.');
    }

    /**
     * Decrypts the compact JWE with the given key. Returns null (does not throw) if decryption fails.
     */
    abstract protected function decryptWithKey(
        string $token,
        Jwk $key,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
    ): ?string;
}
