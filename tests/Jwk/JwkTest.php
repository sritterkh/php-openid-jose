<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Jwk;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\KeyType;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Tests\Fixtures\TestKeys;

#[CoversClass(Jwk::class)]
#[CoversClass(KeyType::class)]
final class JwkTest extends TestCase
{
    #[Test]
    public function itComputesTheRfc7638Thumbprint(): void
    {
        self::assertSame(TestKeys::RFC7638_THUMBPRINT, Jwk::fromArray(TestKeys::RFC7638_RSA)->thumbprint());
    }

    #[Test]
    public function itComputesTheRfc8037Thumbprint(): void
    {
        self::assertSame(TestKeys::RFC8037_THUMBPRINT, Jwk::fromArray(TestKeys::RFC8037_ED25519)->thumbprint());
    }

    #[Test]
    public function thumbprintsIgnoreOptionalMembersAndDependOnTheHash(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7515_ES256);
        $public = $key->toPublic()->withKeyId('other');

        self::assertSame($key->thumbprint(), $public->thumbprint());
        self::assertNotSame($key->thumbprint(), $key->thumbprint('sha512'));
        self::assertSame(43, \strlen(Jwk::fromArray(TestKeys::RFC7515_HS256)->thumbprint()));
    }

    #[Test]
    public function itExposesStandardMembers(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7638_RSA + ['use' => 'sig', 'key_ops' => ['verify']]);

        self::assertSame(KeyType::Rsa, $key->type);
        self::assertSame('2011-04-29', $key->keyId());
        self::assertSame('RS256', $key->algorithm());
        self::assertSame('sig', $key->use());
        self::assertSame(['verify'], $key->operations());
        self::assertNull($key->curve());
        self::assertTrue($key->has('n'));
        self::assertFalse($key->has('d'));
    }

    #[Test]
    public function optionalMembersDefaultToNull(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7515_ES256);

        self::assertNull($key->keyId());
        self::assertNull($key->algorithm());
        self::assertNull($key->use());
        self::assertNull($key->operations());
        self::assertSame('P-256', $key->curve());
    }

    #[Test]
    public function itDecodesBinaryMembers(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7638_RSA);

        self::assertSame("\x01\x00\x01", $key->decodedMember('e'));
        self::assertSame(256, \strlen((string) $key->decodedMember('n')));
        self::assertNull($key->decodedMember('d'));
    }

    #[Test]
    public function onlyBinaryMembersCanBeDecoded(): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('"kid"');

        Jwk::fromArray(TestKeys::RFC7638_RSA)->decodedMember('kid');
    }

    #[Test]
    public function itDetectsPrivateKeys(): void
    {
        self::assertFalse(Jwk::fromArray(TestKeys::RFC7638_RSA)->isPrivate());
        self::assertTrue(Jwk::fromArray(TestKeys::RFC7515_ES256)->isPrivate());
        self::assertTrue(Jwk::fromArray(TestKeys::RFC8037_ED25519)->isPrivate());
        self::assertTrue(Jwk::fromArray(TestKeys::RFC7515_HS256)->isPrivate());
    }

    #[Test]
    public function toPublicRemovesAllPrivateMembers(): void
    {
        $private = Jwk::fromArray(TestKeys::RFC7638_RSA + [
            'd' => 'ZA', 'p' => 'cA', 'q' => 'cQ', 'dp' => 'ZHA', 'dq' => 'ZHE', 'qi' => 'cWk',
        ]);

        self::assertSame(TestKeys::RFC7638_RSA, $private->toPublic()->toArray());
        self::assertFalse(Jwk::fromArray(TestKeys::RFC7515_ES256)->toPublic()->has('d'));
    }

    #[Test]
    public function symmetricKeysHaveNoPublicPart(): void
    {
        $this->expectException(InvalidKeyException::class);

        Jwk::fromArray(TestKeys::RFC7515_HS256)->toPublic();
    }

    /**
     * @param array<string, mixed> $parameters
     */
    #[Test]
    #[DataProvider('keySizes')]
    public function itReportsTheKeySize(array $parameters, int $size): void
    {
        self::assertSame($size, Jwk::fromArray($parameters)->size());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, int}>
     */
    public static function keySizes(): iterable
    {
        yield 'RSA 2048' => [TestKeys::RFC7638_RSA, 2048];
        yield 'RSA with leading zero byte' => [['kty' => 'RSA', 'n' => Base64Url::encode("\0\x7F" . str_repeat("\xFF", 127)), 'e' => 'AQAB'], 1023];
        yield 'RSA all zero' => [['kty' => 'RSA', 'n' => Base64Url::encode("\0\0"), 'e' => 'AQAB'], 0];
        yield 'oct 512' => [TestKeys::RFC7515_HS256, 512];
        yield 'P-256' => [TestKeys::RFC7515_ES256, 256];
        yield 'P-384' => [['crv' => 'P-384'] + TestKeys::RFC7515_ES256, 384];
        yield 'P-521' => [['crv' => 'P-521'] + TestKeys::RFC7515_ES256, 521];
        yield 'Ed25519' => [TestKeys::RFC8037_ED25519, 256];
        yield 'X448' => [['crv' => 'X448'] + TestKeys::RFC8037_ED25519, 448];
        yield 'unknown curve' => [['crv' => 'secp256k1'] + TestKeys::RFC7515_ES256, 0];
    }

    #[Test]
    public function withKeyIdReturnsAModifiedCopy(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7515_ES256);
        $withKid = $key->withKeyId('es-1');

        self::assertNull($key->keyId());
        self::assertSame('es-1', $withKid->keyId());
        self::assertSame('es-2', $withKid->withKeyId('es-2')->keyId());
    }

    #[Test]
    public function debugOutputRedactsPrivateMembers(): void
    {
        $dump = print_r(Jwk::fromArray(TestKeys::RFC7515_ES256), true);

        self::assertStringNotContainsString(TestKeys::RFC7515_ES256['d'], $dump);
        self::assertStringContainsString(TestKeys::RFC7515_ES256['x'], $dump);
        self::assertSame('***', Jwk::fromArray(TestKeys::RFC7515_HS256)->__debugInfo()['k']);
    }

    #[Test]
    public function itParsesJson(): void
    {
        self::assertSame('2011-04-29', Jwk::fromJson((string) json_encode(TestKeys::RFC7638_RSA))->keyId());
    }

    #[Test]
    public function itRejectsInvalidJson(): void
    {
        $this->expectException(InvalidKeyException::class);

        Jwk::fromJson('[1, 2]');
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidKeys(): iterable
    {
        yield 'missing kty' => [['k' => 'AQAB'], '"kty"'];
        yield 'non-string kty' => [['kty' => 1, 'k' => 'AQAB'], '"kty"'];
        yield 'unknown kty' => [['kty' => 'AKP', 'pub' => 'AQAB'], '"AKP"'];
        yield 'RSA without e' => [['kty' => 'RSA', 'n' => 'AQAB'], '"e"'];
        yield 'EC without y' => [['kty' => 'EC', 'crv' => 'P-256', 'x' => 'AQAB'], '"y"'];
        yield 'OKP without x' => [['kty' => 'OKP', 'crv' => 'Ed25519'], '"x"'];
        yield 'oct without k' => [['kty' => 'oct'], '"k"'];
        yield 'non-string kid' => [['kid' => 5] + TestKeys::RFC7638_RSA, '"kid"'];
        yield 'non-string crv' => [['crv' => 256] + TestKeys::RFC7515_ES256, '"crv"'];
        yield 'empty n' => [['n' => ''] + TestKeys::RFC7638_RSA, '"n"'];
        yield 'non-string d' => [TestKeys::RFC7638_RSA + ['d' => 1], '"d"'];
        yield 'n with padding' => [['n' => 'AQAB='] + TestKeys::RFC7638_RSA, '"n"'];
        yield 'key_ops not a list' => [TestKeys::RFC7638_RSA + ['key_ops' => ['a' => 'verify']], '"key_ops"'];
        yield 'key_ops with non-string' => [TestKeys::RFC7638_RSA + ['key_ops' => ['verify', 1]], '"key_ops"'];
        yield 'key_ops not an array' => [TestKeys::RFC7638_RSA + ['key_ops' => 'verify'], '"key_ops"'];
    }

    /**
     * @param array<string, mixed> $parameters
     */
    #[Test]
    #[DataProvider('invalidKeys')]
    public function itRejectsInvalidKeys(array $parameters, string $messagePart): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage($messagePart);

        Jwk::fromArray($parameters);
    }
}
