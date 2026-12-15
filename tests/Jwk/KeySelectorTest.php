<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Jwk;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Tests\Fixtures\TestKeys;

#[CoversClass(KeySelector::class)]
final class KeySelectorTest extends TestCase
{
    /**
     * @param array<string, mixed> $key
     */
    #[Test]
    #[DataProvider('verificationCases')]
    public function itSelectsKeysForVerification(array $key, SignatureAlgorithm $algorithm, ?string $keyId, bool $expected): void
    {
        $selected = KeySelector::forVerification(new JwkSet(Jwk::fromArray($key)), $algorithm, $keyId);

        self::assertSame($expected, $selected !== []);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, SignatureAlgorithm, string|null, bool}>
     */
    public static function verificationCases(): iterable
    {
        $rsa = TestKeys::RFC7638_RSA;
        $es256 = TestKeys::RFC7515_ES256;

        yield 'matching RSA key' => [$rsa, SignatureAlgorithm::RS256, null, true];
        yield 'matching key ID' => [$rsa, SignatureAlgorithm::RS256, '2011-04-29', true];
        yield 'other key ID' => [$rsa, SignatureAlgorithm::RS256, 'rotated', false];
        yield 'key ID requested, key has none' => [$es256, SignatureAlgorithm::ES256, 'k1', false];
        yield 'key alg restricts to RS256' => [$rsa, SignatureAlgorithm::PS256, null, false];
        yield 'RSA key for HMAC (algorithm confusion)' => [$rsa, SignatureAlgorithm::HS256, null, false];
        yield 'RSA key for ECDSA' => [$rsa, SignatureAlgorithm::ES256, null, false];
        yield 'RSA key below 2048 bits' => [self::rsaKey(1024), SignatureAlgorithm::RS256, null, false];
        yield 'RSA key with exactly 2048 bits' => [self::rsaKey(2048), SignatureAlgorithm::PS512, null, true];
        yield 'P-256 key for ES256' => [$es256, SignatureAlgorithm::ES256, null, true];
        yield 'P-256 key for ES384' => [$es256, SignatureAlgorithm::ES384, null, false];
        yield 'Ed25519 key for EdDSA' => [TestKeys::RFC8037_ED25519, SignatureAlgorithm::EdDSA, null, true];
        yield 'Ed25519 key for Ed25519' => [TestKeys::RFC8037_ED25519, SignatureAlgorithm::Ed25519, null, true];
        yield 'X25519 key for EdDSA' => [['crv' => 'X25519'] + TestKeys::RFC8037_ED25519, SignatureAlgorithm::EdDSA, null, false];
        yield 'HMAC key of 512 bits for HS512' => [TestKeys::RFC7515_HS256, SignatureAlgorithm::HS512, null, true];
        yield 'HMAC key of 256 bits for HS384' => [self::octKey(256), SignatureAlgorithm::HS384, null, false];
        yield 'HMAC key of 256 bits for HS256' => [self::octKey(256), SignatureAlgorithm::HS256, null, true];
        yield 'key for encryption' => [$es256 + ['use' => 'enc'], SignatureAlgorithm::ES256, null, false];
        yield 'key for signatures' => [$es256 + ['use' => 'sig'], SignatureAlgorithm::ES256, null, true];
        yield 'key_ops without verify' => [$es256 + ['key_ops' => ['sign']], SignatureAlgorithm::ES256, null, false];
        yield 'key_ops with verify' => [$es256 + ['key_ops' => ['sign', 'verify']], SignatureAlgorithm::ES256, null, true];
    }

    #[Test]
    public function signingRequiresPrivateKeys(): void
    {
        $public = Jwk::fromArray(TestKeys::RFC7515_ES256)->toPublic();
        $private = Jwk::fromArray(TestKeys::RFC7515_ES256 + ['key_ops' => ['sign']]);

        self::assertSame([], KeySelector::forSigning(new JwkSet($public), SignatureAlgorithm::ES256));
        self::assertSame([$private], KeySelector::forSigning(new JwkSet($public, $private), SignatureAlgorithm::ES256));
        self::assertSame([], KeySelector::forSigning(new JwkSet($private), SignatureAlgorithm::ES384));
    }

    #[Test]
    public function itReturnsAllQualifyingKeysInOrder(): void
    {
        $first = Jwk::fromArray(TestKeys::RFC7638_RSA)->withKeyId('a');
        $second = Jwk::fromArray(TestKeys::RFC7638_RSA)->withKeyId('b');
        $other = Jwk::fromArray(TestKeys::RFC7515_ES256);

        self::assertSame([$first, $second], KeySelector::forVerification(new JwkSet($first, $other, $second), SignatureAlgorithm::RS256));
    }

    /**
     * @param array<string, mixed> $key
     */
    #[Test]
    #[DataProvider('encryptionCases')]
    public function itSelectsKeysForEncryptionAndDecryption(
        array $key,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
        bool $forEncryption,
        bool $forDecryption,
    ): void {
        $set = new JwkSet(Jwk::fromArray($key));

        self::assertSame($forEncryption, KeySelector::forEncryption($set, $algorithm, $contentAlgorithm) !== []);
        self::assertSame($forDecryption, KeySelector::forDecryption($set, $algorithm, $contentAlgorithm) !== []);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, KeyEncryptionAlgorithm, ContentEncryptionAlgorithm, bool, bool}>
     */
    public static function encryptionCases(): iterable
    {
        $gcm = ContentEncryptionAlgorithm::A256Gcm;
        $privateRsa = TestKeys::RFC7638_RSA + ['d' => 'ZA'];
        unset($privateRsa['alg']);

        yield 'RSA public key' => [['use' => 'enc'] + self::rsaKey(2048), KeyEncryptionAlgorithm::RsaOaep, $gcm, true, false];
        yield 'RSA private key' => [$privateRsa, KeyEncryptionAlgorithm::RsaOaep256, $gcm, true, true];
        yield 'RSA key restricted to RS256' => [TestKeys::RFC7638_RSA, KeyEncryptionAlgorithm::RsaOaep, $gcm, false, false];
        yield 'RSA key below 2048 bits' => [self::rsaKey(1024), KeyEncryptionAlgorithm::RsaOaep, $gcm, false, false];
        yield 'RSA key for signatures' => [['use' => 'sig'] + self::rsaKey(2048), KeyEncryptionAlgorithm::RsaOaep, $gcm, false, false];
        yield 'P-256 key for ECDH-ES' => [TestKeys::RFC7515_ES256, KeyEncryptionAlgorithm::EcdhEs, $gcm, true, true];
        yield 'X25519 key for ECDH-ES+A256KW' => [['crv' => 'X25519'] + TestKeys::RFC8037_ED25519, KeyEncryptionAlgorithm::EcdhEsA256Kw, $gcm, true, true];
        yield 'Ed25519 key for ECDH-ES' => [TestKeys::RFC8037_ED25519, KeyEncryptionAlgorithm::EcdhEs, $gcm, false, false];
        yield 'RSA key for ECDH-ES' => [self::rsaKey(2048), KeyEncryptionAlgorithm::EcdhEs, $gcm, false, false];
        yield '128 bit key for A128KW' => [self::octKey(128), KeyEncryptionAlgorithm::A128Kw, $gcm, true, true];
        yield '256 bit key for A128KW' => [self::octKey(256), KeyEncryptionAlgorithm::A128Kw, $gcm, false, false];
        yield '192 bit key for A192GCMKW' => [self::octKey(192), KeyEncryptionAlgorithm::A192GcmKw, $gcm, true, true];
        yield '256 bit key for dir with A256GCM' => [self::octKey(256), KeyEncryptionAlgorithm::Direct, $gcm, true, true];
        yield '256 bit key for dir with A256CBC-HS512' => [self::octKey(256), KeyEncryptionAlgorithm::Direct, ContentEncryptionAlgorithm::A256CbcHs512, false, false];
        yield 'key_ops wrapKey only' => [self::octKey(128) + ['key_ops' => ['wrapKey']], KeyEncryptionAlgorithm::A128Kw, $gcm, true, false];
        yield 'key_ops unwrapKey only' => [self::octKey(128) + ['key_ops' => ['unwrapKey']], KeyEncryptionAlgorithm::A128Kw, $gcm, false, true];
    }

    /**
     * @return array<string, mixed>
     */
    private static function rsaKey(int $bits): array
    {
        return ['kty' => 'RSA', 'n' => Base64Url::encode("\x80" . str_repeat("\x01", intdiv($bits, 8) - 1)), 'e' => 'AQAB'];
    }

    /**
     * @return array<string, mixed>
     */
    private static function octKey(int $bits): array
    {
        return ['kty' => 'oct', 'k' => Base64Url::encode(str_repeat('k', intdiv($bits, 8)))];
    }
}
