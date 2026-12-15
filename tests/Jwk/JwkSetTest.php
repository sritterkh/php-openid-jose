<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Jwk;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Tests\Fixtures\TestKeys;

#[CoversClass(JwkSet::class)]
final class JwkSetTest extends TestCase
{
    #[Test]
    public function itSkipsUnusableKeysAsRecommendedByRfc7517(): void
    {
        $set = JwkSet::fromArray(['keys' => [
            TestKeys::RFC7638_RSA,
            ['kty' => 'AKP', 'alg' => 'ML-DSA-44', 'pub' => 'AQAB'],
            ['kty' => 'RSA', 'n' => 'AQAB'],
            'not-a-key',
            TestKeys::RFC8037_ED25519,
        ]]);

        self::assertCount(2, $set);
        self::assertSame('2011-04-29', $set->keys()[0]->keyId());
        self::assertSame('Ed25519', $set->keys()[1]->curve());
    }

    /**
     * @param array<string, mixed> $set
     */
    #[Test]
    #[TestWith([[]])]
    #[TestWith([['keys' => 'none']])]
    #[TestWith([['keys' => ['a' => []]]])]
    public function itRejectsInvalidStructures(array $set): void
    {
        $this->expectException(InvalidKeyException::class);

        JwkSet::fromArray($set);
    }

    #[Test]
    public function itParsesJson(): void
    {
        self::assertCount(1, JwkSet::fromJson('{"keys":[' . json_encode(TestKeys::RFC7638_RSA) . ']}'));
    }

    #[Test]
    public function itRejectsInvalidJson(): void
    {
        $this->expectException(InvalidKeyException::class);

        JwkSet::fromJson('{"keys":');
    }

    #[Test]
    public function itFindsKeysById(): void
    {
        $set = new JwkSet(Jwk::fromArray(TestKeys::RFC7515_ES256), Jwk::fromArray(TestKeys::RFC7638_RSA));

        self::assertSame(TestKeys::RFC7638_RSA, $set->findByKeyId('2011-04-29')?->toArray());
        self::assertNull($set->findByKeyId('unknown'));
    }

    #[Test]
    public function withAppendsAKeyWithoutModifyingTheOriginal(): void
    {
        $set = new JwkSet(Jwk::fromArray(TestKeys::RFC7638_RSA));
        $extended = $set->with(Jwk::fromArray(TestKeys::RFC7515_ES256));

        self::assertCount(1, $set);
        self::assertCount(2, $extended);
    }

    #[Test]
    public function toPublicStripsPrivateMembersAndOmitsSymmetricKeys(): void
    {
        $set = new JwkSet(
            Jwk::fromArray(TestKeys::RFC7515_ES256),
            Jwk::fromArray(TestKeys::RFC7515_HS256),
            Jwk::fromArray(TestKeys::RFC8037_ED25519),
        );

        $public = $set->toPublic();

        self::assertCount(2, $public);
        foreach ($public as $key) {
            self::assertFalse($key->isPrivate());
        }
    }

    #[Test]
    public function itSerializesToTheJwkSetStructure(): void
    {
        $set = new JwkSet(Jwk::fromArray(TestKeys::RFC7638_RSA));

        self::assertSame(['keys' => [TestKeys::RFC7638_RSA]], $set->toArray());
        self::assertSame($set->toArray(), JwkSet::fromArray($set->toArray())->toArray());
    }

    #[Test]
    public function itIsIterableAndCountable(): void
    {
        $keys = [Jwk::fromArray(TestKeys::RFC7638_RSA), Jwk::fromArray(TestKeys::RFC7515_ES256)];

        self::assertSame($keys, iterator_to_array(new JwkSet(...$keys)));
        self::assertCount(0, new JwkSet());
    }
}
