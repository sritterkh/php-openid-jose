<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Serialization;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DoesNotPerformAssertions;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Exception\UnsupportedCriticalHeaderException;
use Sritterkh\Jose\Serialization\Header;

#[CoversClass(Header::class)]
#[CoversClass(UnsupportedCriticalHeaderException::class)]
final class HeaderTest extends TestCase
{
    #[Test]
    #[DoesNotPerformAssertions]
    public function headersWithoutCritAreAccepted(): void
    {
        Header::assertCriticalParametersUnderstood(['alg' => 'RS256']);
    }

    #[Test]
    #[DoesNotPerformAssertions]
    public function understoodCriticalParametersAreAccepted(): void
    {
        Header::assertCriticalParametersUnderstood(['alg' => 'RS256', 'crit' => ['exp'], 'exp' => 1], ['exp']);
    }

    #[Test]
    public function notUnderstoodCriticalParametersAreRejected(): void
    {
        $this->expectException(UnsupportedCriticalHeaderException::class);
        $this->expectExceptionMessage('b64, http://example.com/ext');

        Header::assertCriticalParametersUnderstood(
            ['alg' => 'RS256', 'crit' => ['exp', 'b64', 'http://example.com/ext'], 'exp' => 1, 'b64' => false, 'http://example.com/ext' => true],
            ['exp'],
        );
    }

    #[Test]
    public function keyIdIsOnlyReturnedForStrings(): void
    {
        self::assertSame('k1', Header::keyId(['kid' => 'k1']));
        self::assertNull(Header::keyId([]));
    }
}
