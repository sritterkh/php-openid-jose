<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Algorithm;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;

#[CoversClass(ContentEncryptionAlgorithm::class)]
final class ContentEncryptionAlgorithmTest extends TestCase
{
    #[Test]
    #[TestWith(['A128CBC-HS256', 256])]
    #[TestWith(['A192CBC-HS384', 384])]
    #[TestWith(['A256CBC-HS512', 512])]
    #[TestWith(['A128GCM', 128])]
    #[TestWith(['A192GCM', 192])]
    #[TestWith(['A256GCM', 256])]
    public function itReadsTheAlgorithmAndKnowsItsKeySize(string $name, int $keySize): void
    {
        $algorithm = ContentEncryptionAlgorithm::fromHeader(['alg' => 'dir', 'enc' => $name]);

        self::assertSame($name, $algorithm->value);
        self::assertSame($keySize, $algorithm->keySize());
    }

    #[Test]
    public function itRejectsUnknownAlgorithms(): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);

        ContentEncryptionAlgorithm::fromHeader(['enc' => 'A256CTR']);
    }

    #[Test]
    public function itRejectsAMissingAlgorithm(): void
    {
        $this->expectException(MalformedTokenException::class);

        ContentEncryptionAlgorithm::fromHeader(['alg' => 'dir']);
    }
}
