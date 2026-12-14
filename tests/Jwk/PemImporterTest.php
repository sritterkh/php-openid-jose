<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Jwk;

use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Jwk\KeyType;
use Authwerk\Jose\Jwk\PemImporter;
use Authwerk\Jose\Serialization\Base64Url;
use OpenSSLAsymmetricKey;
use OpenSSLCertificateSigningRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(PemImporter::class)]
final class PemImporterTest extends TestCase
{
    private static ?OpenSSLAsymmetricKey $rsa = null;

    #[Test]
    public function itImportsRsaPrivateAndPublicKeys(): void
    {
        $key = self::rsa();
        $privatePem = self::export($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        $publicPem = $details['key'];

        $private = PemImporter::import($privatePem);
        $public = PemImporter::import($publicPem);

        self::assertSame(KeyType::Rsa, $private->type);
        self::assertTrue($private->isPrivate());
        self::assertSame(2048, $private->size());
        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi'] as $member) {
            self::assertTrue($private->has($member), $member);
        }
        self::assertFalse($public->isPrivate());
        self::assertSame($private->toPublic()->toArray(), $public->toArray());
    }

    #[Test]
    public function itImportsEncryptedPrivateKeys(): void
    {
        $pem = self::export(self::rsa(), 'correct horse');

        self::assertTrue(PemImporter::import($pem, 'correct horse')->isPrivate());

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('wrong passphrase');

        PemImporter::import($pem, 'wrong');
    }

    #[Test]
    #[TestWith(['prime256v1', 'P-256', 32])]
    #[TestWith(['secp384r1', 'P-384', 48])]
    #[TestWith(['secp521r1', 'P-521', 66])]
    public function itImportsEcKeysWithFixedLengthCoordinates(string $opensslCurve, string $curve, int $length): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => $opensslCurve]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $pem = self::export($key);

        $jwk = PemImporter::import($pem);

        self::assertSame($curve, $jwk->curve());
        self::assertSame($length, \strlen((string) $jwk->decodedMember('x')));
        self::assertSame($length, \strlen((string) $jwk->decodedMember('y')));
        self::assertSame($length, \strlen((string) $jwk->decodedMember('d')));
    }

    #[Test]
    public function itImportsEd25519KeysOnPhp84AndLater(): void
    {
        if (!\defined('OPENSSL_KEYTYPE_ED25519')) {
            self::markTestSkipped('Ed25519 keys in ext-openssl require PHP 8.4.');
        }

        $key = openssl_pkey_new(['private_key_type' => \constant('OPENSSL_KEYTYPE_ED25519')]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $pem = self::export($key);

        $jwk = PemImporter::import($pem);

        self::assertSame(KeyType::OctetKeyPair, $jwk->type);
        self::assertSame('Ed25519', $jwk->curve());
        self::assertSame(32, \strlen((string) $jwk->decodedMember('d')));
    }

    #[Test]
    public function certificatesCarryChainAndThumbprints(): void
    {
        $certificatePem = self::certificate(self::rsa());
        $der = (string) base64_decode((string) preg_replace('/-----[A-Z ]+-----|\s+/', '', $certificatePem), true);

        $jwk = PemImporter::import($certificatePem);

        self::assertFalse($jwk->isPrivate());
        self::assertSame([base64_encode($der)], $jwk->toArray()['x5c']);
        self::assertSame(Base64Url::encode(hash('sha256', $der, true)), $jwk->toArray()['x5t#S256']);
        self::assertSame(Base64Url::encode(sha1($der, true)), $jwk->toArray()['x5t']);
    }

    #[Test]
    public function aPrivateKeyAndItsCertificateFormABundle(): void
    {
        $key = self::rsa();
        $privatePem = self::export($key);

        $jwk = PemImporter::import($privatePem . "\n" . self::certificate($key));

        self::assertTrue($jwk->isPrivate());
        self::assertTrue($jwk->has('x5t#S256'));
        self::assertTrue($jwk->toPublic()->has('x5c'), 'the certificate chain is public information');
    }

    #[Test]
    public function aPrivateKeyMustMatchItsCertificate(): void
    {
        $other = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $other);
        $privatePem = self::export(self::rsa());

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('does not match the certificate');

        PemImporter::import($privatePem . self::certificate($other));
    }

    #[Test]
    #[TestWith(['no key at all', 'contains no PEM-encoded key'])]
    #[TestWith(["-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", 'could not be read'])]
    #[TestWith(["-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", 'could not be read'])]
    #[TestWith(["-----BEGIN CERTIFICATE-----\n====\n-----END CERTIFICATE-----", 'not valid Base64'])]
    public function invalidInputIsRejected(string $pem, string $message): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage($message);

        PemImporter::import($pem);
    }

    #[Test]
    public function unsupportedCurvesAreRejected(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp256k1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $pem = self::export($key);

        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('"secp256k1" is not supported');

        PemImporter::import($pem);
    }

    private static function rsa(): OpenSSLAsymmetricKey
    {
        if (self::$rsa === null) {
            $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
            self::$rsa = $key;
        }

        return self::$rsa;
    }

    private static function certificate(OpenSSLAsymmetricKey $key): string
    {
        $csrKey = $key; // passed by reference
        $csr = openssl_csr_new(['commonName' => 'authwerk-test'], $csrKey, ['digest_alg' => 'sha256']);
        self::assertInstanceOf(OpenSSLCertificateSigningRequest::class, $csr);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        self::assertNotFalse($certificate);
        self::assertTrue(openssl_x509_export($certificate, $pem));
        self::assertIsString($pem);

        return $pem;
    }

    private static function export(OpenSSLAsymmetricKey $key, ?string $passphrase = null): string
    {
        self::assertTrue(openssl_pkey_export($key, $pem, $passphrase));
        self::assertIsString($pem);

        return $pem;
    }
}
