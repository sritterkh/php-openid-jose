<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwe;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\Header;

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
