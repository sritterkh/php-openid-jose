<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Jws;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\InvalidKeyException;
use Authwerk\Jose\Exception\MalformedTokenException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Jws\AbstractJwsSigner;
use Authwerk\Jose\Serialization\CompactJws;
use Authwerk\Jose\Tests\Fixtures\HmacJwsSigner;
use Authwerk\Jose\Tests\Fixtures\HmacJwsVerifier;
use Authwerk\Jose\Tests\Fixtures\TestKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(AbstractJwsSigner::class)]
final class AbstractJwsSignerTest extends TestCase
{
    #[Test]
    public function itProducesAVerifiableCompactJws(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7515_HS256);

        $token = (new HmacJwsSigner())->sign('{"sub":"alice"}', $key, SignatureAlgorithm::HS512, ['typ' => 'JWT']);
        $verified = (new HmacJwsVerifier())->verify($token, new JwkSet($key), [SignatureAlgorithm::HS512]);

        self::assertSame(['alg' => 'HS512', 'typ' => 'JWT'], $verified->header);
        self::assertSame('{"sub":"alice"}', $verified->payload);
    }

    #[Test]
    public function theAlgorithmHeaderCannotBeOverridden(): void
    {
        $token = (new HmacJwsSigner())->sign('{}', Jwk::fromArray(TestKeys::RFC7515_HS256), SignatureAlgorithm::HS256, ['alg' => 'none']);

        self::assertSame('HS256', CompactJws::fromString($token)->header['alg']);
    }

    #[Test]
    public function theKeyIdIsTakenFromTheKeyUnlessGiven(): void
    {
        $key = Jwk::fromArray(TestKeys::RFC7515_HS256)->withKeyId('from-key');
        $signer = new HmacJwsSigner();

        self::assertSame('from-key', CompactJws::fromString($signer->sign('{}', $key, SignatureAlgorithm::HS256))->keyId());
        self::assertSame('explicit', CompactJws::fromString($signer->sign('{}', $key, SignatureAlgorithm::HS256, ['kid' => 'explicit']))->keyId());
        self::assertNull(CompactJws::fromString($signer->sign('{}', Jwk::fromArray(TestKeys::RFC7515_HS256), SignatureAlgorithm::HS256))->keyId());
    }

    #[Test]
    public function publicKeysCannotSign(): void
    {
        $this->expectException(InvalidKeyException::class);
        $this->expectExceptionMessage('"RS256"');

        (new HmacJwsSigner())->sign('{}', Jwk::fromArray(TestKeys::RFC7638_RSA), SignatureAlgorithm::RS256);
    }

    #[Test]
    public function keysOfTheWrongTypeCannotSign(): void
    {
        $this->expectException(InvalidKeyException::class);

        (new HmacJwsSigner())->sign('{}', Jwk::fromArray(TestKeys::RFC7515_ES256), SignatureAlgorithm::HS256);
    }

    #[Test]
    public function malformedHeaderParametersAreRejected(): void
    {
        $this->expectException(MalformedTokenException::class);

        (new HmacJwsSigner())->sign('{}', Jwk::fromArray(TestKeys::RFC7515_HS256), SignatureAlgorithm::HS256, ['typ' => 42]);
    }
}
