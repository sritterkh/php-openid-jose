<?php

declare(strict_types=1);

namespace Authwerk\Jose\Jwe;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Jwk\KeySelector;
use Authwerk\Jose\Serialization\Header;

/**
 * Implements header handling and key checks for {@see JweEncrypter}; backends only provide the encryption.
 */
abstract class AbstractJweEncrypter implements JweEncrypter
{
    final public function encrypt(
        string $plaintext,
        Jwk $recipientKey,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        array $header = [],
    ): string {
        if (KeySelector::forEncryption(new JwkSet($recipientKey), $algorithm, $contentAlgorithm) === []) {
            throw new InvalidKeyException(\sprintf(
                'The key is not permitted for encryption with "%s" / "%s".',
                $algorithm->value,
                $contentAlgorithm->value,
            ));
        }

        $header = ['alg' => $algorithm->value, 'enc' => $contentAlgorithm->value] + $header;
        if (!\array_key_exists('kid', $header) && $recipientKey->keyId() !== null) {
            $header['kid'] = $recipientKey->keyId();
        }
        Header::assertWellFormed($header);

        return $this->encryptWithKey($plaintext, $header, $recipientKey);
    }

    /**
     * Produces the compact JWE. The header already contains "alg", "enc" and, if available, "kid".
     *
     * @param array<string, mixed> $header
     */
    abstract protected function encryptWithKey(string $plaintext, array $header, Jwk $recipientKey): string;
}
