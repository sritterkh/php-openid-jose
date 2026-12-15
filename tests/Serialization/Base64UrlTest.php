<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Base64Url;

#[CoversClass(Base64Url::class)]
final class Base64UrlTest extends TestCase
{
    #[Test]
    public function itEncodesTheRfc7515AppendixCExample(): void
    {
        self::assertSame('A-z_4ME', Base64Url::encode(\chr(3) . \chr(236) . \chr(255) . \chr(224) . \chr(193)));
    }

    #[Test]
    public function itRoundTripsArbitraryBinaryData(): void
    {
        for ($length = 0; $length < 64; ++$length) {
            $data = $length === 0 ? '' : random_bytes($length);
            self::assertSame($data, Base64Url::decode(Base64Url::encode($data)));
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidEncodings(): iterable
    {
        yield 'padding' => ['A-z_4ME='];
        yield 'standard alphabet' => ['A+z/4ME'];
        yield 'whitespace' => ['A-z_ 4ME'];
        yield 'impossible length' => ['A'];
        yield 'non-canonical trailing bits' => ['A-z_4MF'];
        yield 'trailing newline' => ["A-z_4ME\n"];
    }

    #[Test]
    #[DataProvider('invalidEncodings')]
    public function itRejectsInvalidEncodings(string $encoded): void
    {
        $this->expectException(MalformedTokenException::class);

        Base64Url::decode($encoded);
    }
}
