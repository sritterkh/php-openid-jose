<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\Jose\Serialization\Header;
use Sritterkh\Jose\Serialization\Json;
use Sritterkh\Jose\Tests\Fixtures\TestKeys;

#[CoversClass(CompactJws::class)]
#[CoversClass(Header::class)]
final class CompactJwsTest extends TestCase
{
    #[Test]
    public function itParsesTheRfc7515AppendixA1Example(): void
    {
        $jws = CompactJws::fromString(TestKeys::RFC7515_HS256_JWS);

        self::assertSame(['typ' => 'JWT', 'alg' => 'HS256'], $jws->header);
        self::assertSame("{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}", $jws->payload);
        self::assertSame(32, \strlen($jws->signature));
        self::assertSame(substr(TestKeys::RFC7515_HS256_JWS, 0, (int) strrpos(TestKeys::RFC7515_HS256_JWS, '.')), $jws->signingInput());
        self::assertNull($jws->keyId());
    }

    #[Test]
    public function itExposesTheKeyId(): void
    {
        $jws = CompactJws::fromString(self::token(['alg' => 'RS256', 'kid' => 'key-1']));

        self::assertSame('key-1', $jws->keyId());
    }

    #[Test]
    public function itAcceptsAnEmptyPayload(): void
    {
        self::assertSame('', CompactJws::fromString(self::token(['alg' => 'RS256'], ''))->payload);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedTokens(): iterable
    {
        $header = Base64Url::encode('{"alg":"RS256"}');

        yield 'two segments' => [$header . '.e30'];
        yield 'four segments' => [$header . '.e30.c2ln.c2ln'];
        yield 'empty header' => ['.e30.c2ln'];
        yield 'empty signature' => [$header . '.e30.'];
        yield 'header not Base64url' => ['e30=.e30.c2ln'];
        yield 'payload not Base64url' => [$header . '.e3+.c2ln'];
        yield 'signature not Base64url' => [$header . '.e30.c2l*'];
        yield 'header not JSON' => [Base64Url::encode('alg') . '.e30.c2ln'];
        yield 'header is a JSON array' => [Base64Url::encode('["RS256"]') . '.e30.c2ln'];
        yield 'kid not a string' => [self::token(['alg' => 'RS256', 'kid' => 1])];
        yield 'typ not a string' => [self::token(['alg' => 'RS256', 'typ' => ['JWT']])];
        yield 'crit empty' => [self::token(['alg' => 'RS256', 'crit' => []])];
        yield 'crit not a list' => [self::token(['alg' => 'RS256', 'crit' => ['a' => 'b64']])];
        yield 'crit names a missing parameter' => [self::token(['alg' => 'RS256', 'crit' => ['b64']])];
        yield 'crit entry not a string' => [self::token(['alg' => 'RS256', 'crit' => [1]])];
    }

    #[Test]
    #[DataProvider('malformedTokens')]
    public function itRejectsMalformedTokens(string $token): void
    {
        $this->expectException(MalformedTokenException::class);

        CompactJws::fromString($token);
    }

    /**
     * @param array<string, mixed> $header
     */
    private static function token(array $header, string $payload = '{}'): string
    {
        return Base64Url::encode(Json::encode($header)) . '.' . Base64Url::encode($payload) . '.' . Base64Url::encode('signature');
    }
}
