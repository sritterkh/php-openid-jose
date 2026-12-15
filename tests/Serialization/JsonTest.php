<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Serialization\Json;

#[CoversClass(Json::class)]
final class JsonTest extends TestCase
{
    #[Test]
    public function itDecodesObjectsToAssociativeArrays(): void
    {
        self::assertSame(['alg' => 'RS256', 'nested' => ['a' => 1]], Json::decodeObject('{"alg":"RS256","nested":{"a":1}}'));
    }

    #[Test]
    public function itKeepsBigIntegersAsStrings(): void
    {
        self::assertSame(['n' => '123456789012345678901234567890'], Json::decodeObject('{"n":123456789012345678901234567890}'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nonObjects(): iterable
    {
        yield 'array' => ['["alg"]'];
        yield 'string' => ['"alg"'];
        yield 'number' => ['42'];
        yield 'null' => ['null'];
        yield 'invalid' => ['{"alg":'];
        yield 'empty' => [''];
    }

    #[Test]
    #[DataProvider('nonObjects')]
    public function itRejectsEverythingButObjects(string $json): void
    {
        $this->expectException(MalformedTokenException::class);

        Json::decodeObject($json);
    }

    #[Test]
    public function itEncodesWithoutEscapingSlashesOrUnicode(): void
    {
        self::assertSame('{"iss":"https://op.example/ä"}', Json::encode(['iss' => 'https://op.example/ä']));
    }

    #[Test]
    public function itRejectsUnencodableValues(): void
    {
        $this->expectException(MalformedTokenException::class);

        Json::encode(['invalid' => "\xB1\x31"]);
    }
}
