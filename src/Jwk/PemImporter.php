<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jwk;

use OpenSSLAsymmetricKey;
use SensitiveParameter;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Serialization\Base64Url;

/**
 * Converts PEM-encoded keys and X.509 certificates to JWKs (requires ext-openssl).
 *
 * Supported input:
 * - private keys (PKCS#1, PKCS#8, SEC1; optionally encrypted) and public keys for RSA, EC (P-256, P-384, P-521),
 *   Ed25519 and X25519
 * - X.509 certificates; the JWK then carries "x5c", "x5t" and "x5t#S256" (RFC 7517, sections 4.7 to 4.9)
 * - bundles of a private key and its certificate chain, e.g. for "private_key_jwt" with Microsoft Entra ID, which
 *   identifies the key by certificate thumbprint. The private key must match the first certificate.
 */
final class PemImporter
{
    private const CURVES = [
        'prime256v1' => ['P-256', 32],
        'secp384r1' => ['P-384', 48],
        'secp521r1' => ['P-521', 66],
    ];

    private function __construct() {}

    /**
     * @throws InvalidKeyException
     */
    public static function import(#[SensitiveParameter] string $pem, #[SensitiveParameter] ?string $passphrase = null): Jwk
    {
        if (!\extension_loaded('openssl')) {
            throw new InvalidKeyException('Importing PEM keys requires the openssl extension.'); // @codeCoverageIgnore
        }

        $certificates = self::certificates($pem);
        $hasPrivateKey = preg_match('/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/', $pem) === 1;
        $hasPublicKey = preg_match('/-----BEGIN (?:RSA )?PUBLIC KEY-----/', $pem) === 1;

        if ($hasPrivateKey) {
            // Never null: without a passphrase, OpenSSL asks for one on the terminal and blocks the process.
            $key = openssl_pkey_get_private($pem, $passphrase ?? '');
            if ($key === false) {
                throw new InvalidKeyException('The private key could not be read (wrong passphrase or unsupported format).');
            }
        } elseif ($hasPublicKey || $certificates !== []) {
            $key = openssl_pkey_get_public($hasPublicKey ? $pem : self::toPem($certificates[0]));
            if ($key === false) {
                throw new InvalidKeyException('The public key or certificate could not be read.');
            }
        } else {
            throw new InvalidKeyException('The value contains no PEM-encoded key or certificate.');
        }

        $parameters = self::parameters($key, $hasPrivateKey);

        if ($certificates !== []) {
            if ($hasPrivateKey) {
                $certificateKey = openssl_pkey_get_public(self::toPem($certificates[0]));
                if ($certificateKey === false || self::publicParameters(self::parameters($certificateKey, false)) !== self::publicParameters($parameters)) {
                    throw new InvalidKeyException('The private key does not match the certificate.');
                }
            }
            $parameters['x5c'] = array_map(base64_encode(...), $certificates);
            $parameters['x5t'] = Base64Url::encode(sha1($certificates[0], true));
            $parameters['x5t#S256'] = Base64Url::encode(hash('sha256', $certificates[0], true));
        }

        return Jwk::fromArray($parameters);
    }

    /**
     * @return array<string, string>
     */
    private static function parameters(OpenSSLAsymmetricKey $key, bool $private): array
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new InvalidKeyException('The key details could not be read.'); // @codeCoverageIgnore
        }

        $type = $details['type'] ?? null;

        if ($type === \OPENSSL_KEYTYPE_RSA && \is_array($details['rsa'] ?? null)) {
            $rsa = $details['rsa'];
            $members = ['n' => 'n', 'e' => 'e'] + ($private ? ['d' => 'd', 'p' => 'p', 'q' => 'q', 'dp' => 'dmp1', 'dq' => 'dmq1', 'qi' => 'iqmp'] : []);

            return ['kty' => 'RSA'] + array_map(static fn(string $source): string => Base64Url::encode(self::binary($rsa, $source)), $members);
        }

        if ($type === \OPENSSL_KEYTYPE_EC && \is_array($details['ec'] ?? null)) {
            $ec = $details['ec'];
            $curveName = $ec['curve_name'] ?? null;
            if (!\is_string($curveName) || !isset(self::CURVES[$curveName])) {
                throw new InvalidKeyException(\sprintf('The elliptic curve "%s" is not supported.', \is_string($curveName) ? $curveName : 'unknown'));
            }
            [$curve, $length] = self::CURVES[$curveName];
            $parameters = [
                'kty' => 'EC',
                'crv' => $curve,
                'x' => Base64Url::encode(str_pad(self::binary($ec, 'x'), $length, "\0", \STR_PAD_LEFT)),
                'y' => Base64Url::encode(str_pad(self::binary($ec, 'y'), $length, "\0", \STR_PAD_LEFT)),
            ];
            if ($private) {
                $parameters['d'] = Base64Url::encode(str_pad(self::binary($ec, 'd'), $length, "\0", \STR_PAD_LEFT));
            }

            return $parameters;
        }

        foreach (['ed25519' => 'Ed25519', 'x25519' => 'X25519'] as $member => $curve) {
            if (\is_array($details[$member] ?? null)) {
                $okp = $details[$member];
                $parameters = ['kty' => 'OKP', 'crv' => $curve, 'x' => Base64Url::encode(self::binary($okp, 'pub_key'))];
                if ($private) {
                    $parameters['d'] = Base64Url::encode(self::binary($okp, 'priv_key'));
                }

                return $parameters;
            }
        }

        throw new InvalidKeyException('The key type is not supported.');
    }

    /**
     * @param array<array-key, mixed> $details
     */
    private static function binary(array $details, string $member): string
    {
        $value = $details[$member] ?? null;
        if (!\is_string($value) || $value === '') {
            throw new InvalidKeyException(\sprintf('The key lacks the component "%s".', $member)); // @codeCoverageIgnore
        }

        return $value;
    }

    /**
     * @param array<string, string> $parameters
     *
     * @return array<string, string>
     */
    private static function publicParameters(array $parameters): array
    {
        return array_intersect_key($parameters, array_flip(['kty', 'crv', 'n', 'e', 'x', 'y']));
    }

    /**
     * @return list<string> DER-encoded certificates in the order of the input
     */
    private static function certificates(string $pem): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----/', $pem, $matches);

        $certificates = [];
        foreach ($matches[1] as $body) {
            $der = base64_decode((string) preg_replace('/\s+/', '', $body), true);
            if ($der === false || $der === '') {
                throw new InvalidKeyException('A certificate is not valid Base64.');
            }
            $certificates[] = $der;
        }

        return $certificates;
    }

    private static function toPem(string $der): string
    {
        return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
    }
}
