<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\TokenFormat;

#[CoversClass(TokenFormat::class)]
final class TokenFormatTest extends TestCase
{
    #[Test]
    public function itDetectsJwsAndJwe(): void
    {
        self::assertSame(TokenFormat::Jws, TokenFormat::detect('a.b.c'));
        self::assertSame(TokenFormat::Jwe, TokenFormat::detect('a..c.d.e'));
    }

    #[Test]
    #[TestWith([''])]
    #[TestWith(['a.b'])]
    #[TestWith(['a.b.c.d'])]
    #[TestWith(['a.b.c.d.e.f'])]
    public function itRejectsOtherFormats(string $token): void
    {
        $this->expectException(MalformedTokenException::class);

        TokenFormat::detect($token);
    }
}
