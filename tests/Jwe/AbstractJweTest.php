<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Jwe;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Exception\AlgorithmNotAllowedException;
use Authwerk\Jose\Exception\DecryptionFailedException;
use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Exception\UnsupportedCriticalHeaderException;
use Authwerk\Jose\Jwe\AbstractJweDecrypter;
use Authwerk\Jose\Jwe\AbstractJweEncrypter;
use Authwerk\Jose\Jwe\DecryptedJwe;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\Jose\Tests\Fixtures\DirectAesGcmDecrypter;
use Authwerk\Jose\Tests\Fixtures\DirectAesGcmEncrypter;
use Authwerk\Jose\Tests\Fixtures\DirectAesGcmJwe;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(AbstractJweEncrypter::class)]
#[CoversClass(AbstractJweDecrypter::class)]
#[CoversClass(DecryptedJwe::class)]
final class AbstractJweTest extends TestCase
{
    private const DIR = [KeyEncryptionAlgorithm::Direct];
    private const GCM = [ContentEncryptionAlgorithm::A256Gcm];

    private Jwk $key;

    protected function setUp(): void
    {
        $this->key = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(random_bytes(32)), 'kid' => 'enc-1']);
    }

    #[Test]
    public function itRoundTrips(): void
    {
        $encrypter = new DirectAesGcmEncrypter();
        $token = $encrypter->encrypt('secret claims', $this->key, KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256Gcm, ['cty' => 'JWT']);

        $decrypted = (new DirectAesGcmDecrypter())->decrypt($token, new JwkSet($this->key), self::DIR, self::GCM);

        self::assertSame(['alg' => 'dir', 'enc' => 'A256GCM', 'cty' => 'JWT', 'kid' => 'enc-1'], $encrypter->lastHeader);
        self::assertSame('secret claims', $decrypted->plaintext);
        self::assertSame(KeyEncryptionAlgorithm::Direct, $decrypted->algorithm);
        self::assertSame(ContentEncryptionAlgorithm::A256Gcm, $decrypted->contentAlgorithm);
        self::assertSame($this->key, $decrypted->key);
        self::assertTrue($decrypted->isNestedJwt());
    }

    /**
     * @param array<string, mixed> $extra
     */
    #[Test]
    #[TestWith([['cty' => 'jwt'], true])]
    #[TestWith([['cty' => 'application/json'], false])]
    #[TestWith([[], false])]
    public function nestedJwtsAreDetectedCaseInsensitively(array $extra, bool $nested): void
    {
        $result = new DecryptedJwe(['alg' => 'dir', 'enc' => 'A256GCM'] + $extra, '', KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256Gcm, $this->key);

        self::assertSame($nested, $result->isNestedJwt());
    }

    #[Test]
    public function theEncrypterRejectsUnsuitableKeys(): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('"dir" / "A128GCM"');

        (new DirectAesGcmEncrypter())->encrypt('x', $this->key, KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A128Gcm);
    }

    #[Test]
    public function theEncrypterKeepsAnExplicitKeyId(): void
    {
        $encrypter = new DirectAesGcmEncrypter();
        $encrypter->encrypt('x', $this->key, KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256Gcm, ['kid' => 'explicit']);

        self::assertSame('explicit', $encrypter->lastHeader['kid'] ?? null);
    }

    #[Test]
    public function keyEncryptionAlgorithmsOutsideTheAllowListAreRejected(): void
    {
        $this->expectException(AlgorithmNotAllowedException::class);
        $this->expectExceptionMessage('"dir" is not allowed. Allowed algorithms: RSA-OAEP-256.');

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(), new JwkSet($this->key), [KeyEncryptionAlgorithm::RsaOaep256], self::GCM);
    }

    #[Test]
    public function contentEncryptionAlgorithmsOutsideTheAllowListAreRejected(): void
    {
        $this->expectException(AlgorithmNotAllowedException::class);
        $this->expectExceptionMessage('"A256GCM" is not allowed. Allowed algorithms: A128CBC-HS256.');

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(), new JwkSet($this->key), self::DIR, [ContentEncryptionAlgorithm::A128CbcHs256]);
    }

    #[Test]
    public function compressedJwesAreRejected(): void
    {
        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('"zip"');

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(['zip' => 'DEF']), new JwkSet($this->key), self::DIR, self::GCM);
    }

    #[Test]
    public function unknownCriticalHeadersAreRejected(): void
    {
        $this->expectException(UnsupportedCriticalHeaderException::class);

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(['crit' => ['exp'], 'exp' => 1]), new JwkSet($this->key), self::DIR, self::GCM);
    }

    #[Test]
    public function understoodCriticalHeadersAreAccepted(): void
    {
        $decrypted = (new DirectAesGcmDecrypter())->decrypt($this->encrypt(['crit' => ['exp'], 'exp' => 1]), new JwkSet($this->key), self::DIR, self::GCM, ['exp']);

        self::assertSame('secret', $decrypted->plaintext);
    }

    #[Test]
    public function aMissingKeyIsReported(): void
    {
        $this->expectException(KeyNotFoundException::class);

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(), new JwkSet($this->key->withKeyId('other')), self::DIR, self::GCM);
    }

    #[Test]
    public function allCandidateKeysAreTried(): void
    {
        $token = DirectAesGcmJwe::encrypt('secret', ['alg' => 'dir', 'enc' => 'A256GCM'], (string) $this->key->decodedMember('k'));
        $wrongKey = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(random_bytes(32))]);

        $decrypted = (new DirectAesGcmDecrypter())->decrypt($token, new JwkSet($wrongKey, $this->key), self::DIR, self::GCM);

        self::assertSame($this->key, $decrypted->key);
    }

    #[Test]
    public function aWrongKeyFailsWithAGenericMessage(): void
    {
        $wrongKey = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(random_bytes(32)), 'kid' => 'enc-1']);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The JWE could not be decrypted.');

        (new DirectAesGcmDecrypter())->decrypt($this->encrypt(), new JwkSet($wrongKey), self::DIR, self::GCM);
    }

    /**
     * @param array<string, mixed> $header
     */
    private function encrypt(array $header = []): string
    {
        return (new DirectAesGcmEncrypter())->encrypt('secret', $this->key, KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256Gcm, $header);
    }
}
