<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\CompactJwe;
use Sritterkh\Jose\Serialization\Header;
use Sritterkh\Jose\Serialization\Json;

#[CoversClass(CompactJwe::class)]
#[CoversClass(Header::class)]
final class CompactJweTest extends TestCase
{
    #[Test]
    public function itParsesTheHeaderAndKeepsTheToken(): void
    {
        $token = self::token(['alg' => 'RSA-OAEP', 'enc' => 'A256GCM', 'kid' => 'enc-1']);

        $jwe = CompactJwe::fromString($token);

        self::assertSame($token, $jwe->token);
        self::assertSame(['alg' => 'RSA-OAEP', 'enc' => 'A256GCM', 'kid' => 'enc-1'], $jwe->header);
        self::assertSame('enc-1', $jwe->keyId());
    }

    #[Test]
    public function itAcceptsAnEmptyEncryptedKeyForDirectEncryption(): void
    {
        $jwe = CompactJwe::fromString(self::token(['alg' => 'dir', 'enc' => 'A256GCM'], encryptedKey: ''));

        self::assertNull($jwe->keyId());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedTokens(): iterable
    {
        $header = Base64Url::encode('{"alg":"dir","enc":"A256GCM"}');

        yield 'three segments' => [$header . '.a.b'];
        yield 'six segments' => [$header . '..aXY.Y3Q.dGFn.eA'];
        yield 'empty header' => ['..aXY.Y3Q.dGFn'];
        yield 'empty iv' => [$header . '...Y3Q.dGFn'];
        yield 'empty ciphertext' => [$header . '..aXY..dGFn'];
        yield 'empty tag' => [$header . '..aXY.Y3Q.'];
        yield 'invalid Base64url' => [$header . '..aXY.Y3Q=.dGFn'];
        yield 'header not an object' => [Base64Url::encode('[]') . '..aXY.Y3Q.dGFn'];
        yield 'enc not a string' => [self::token(['alg' => 'dir', 'enc' => 256])];
    }

    #[Test]
    #[DataProvider('malformedTokens')]
    public function itRejectsMalformedTokens(string $token): void
    {
        $this->expectException(MalformedTokenException::class);

        CompactJwe::fromString($token);
    }

    /**
     * @param array<string, mixed> $header
     */
    private static function token(array $header, string $encryptedKey = 'a2V5'): string
    {
        return implode('.', [Base64Url::encode(Json::encode($header)), $encryptedKey, 'aXY', 'Y3Q', 'dGFn']);
    }
}
