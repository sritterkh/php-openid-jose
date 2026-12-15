<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

use RuntimeException;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\Json;

/**
 * Minimal implementation of "dir" + "A128GCM"/"A256GCM" (RFC 7516 section 5.1) for testing the JWE base classes.
 */
final class DirectAesGcmJwe
{
    private function __construct() {}

    /**
     * @param array<string, mixed> $header
     */
    public static function encrypt(string $plaintext, array $header, string $key): string
    {
        $encodedHeader = Base64Url::encode(Json::encode($header));
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, self::cipher($key), $key, \OPENSSL_RAW_DATA, $iv, $tag, $encodedHeader, 16);
        if ($ciphertext === false || !\is_string($tag)) {
            throw new RuntimeException('Encryption failed.');
        }

        return implode('.', [$encodedHeader, '', Base64Url::encode($iv), Base64Url::encode($ciphertext), Base64Url::encode($tag)]);
    }

    public static function decrypt(string $token, string $key): ?string
    {
        [$encodedHeader, , $iv, $ciphertext, $tag] = explode('.', $token) + ['', '', '', '', ''];
        $plaintext = openssl_decrypt(
            Base64Url::decode($ciphertext),
            self::cipher($key),
            $key,
            \OPENSSL_RAW_DATA,
            Base64Url::decode($iv),
            Base64Url::decode($tag),
            $encodedHeader,
        );

        return $plaintext === false ? null : $plaintext;
    }

    private static function cipher(string $key): string
    {
        return \strlen($key) === 16 ? 'aes-128-gcm' : 'aes-256-gcm';
    }
}
