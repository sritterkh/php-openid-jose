<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Algorithm;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Jwk\KeyType;

#[CoversClass(KeyEncryptionAlgorithm::class)]
final class KeyEncryptionAlgorithmTest extends TestCase
{
    #[Test]
    public function itReadsTheAlgorithmFromAHeader(): void
    {
        self::assertSame(KeyEncryptionAlgorithm::EcdhEsA256Kw, KeyEncryptionAlgorithm::fromHeader(['alg' => 'ECDH-ES+A256KW']));
    }

    #[Test]
    #[TestWith(['RSA1_5'])]
    #[TestWith(['PBES2-HS256+A128KW'])]
    #[TestWith(['none'])]
    public function itRejectsDeliberatelyUnsupportedAlgorithms(string $algorithm): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);

        KeyEncryptionAlgorithm::fromHeader(['alg' => $algorithm]);
    }

    #[Test]
    public function itRejectsAMissingAlgorithm(): void
    {
        $this->expectException(MalformedTokenException::class);

        KeyEncryptionAlgorithm::fromHeader(['enc' => 'A256GCM']);
    }

    /**
     * @return iterable<string, array{KeyEncryptionAlgorithm, list<KeyType>, bool, int|null, bool}>
     */
    public static function properties(): iterable
    {
        $ec = [KeyType::EllipticCurve, KeyType::OctetKeyPair];

        yield 'RSA-OAEP' => [KeyEncryptionAlgorithm::RsaOaep, [KeyType::Rsa], false, null, false];
        yield 'RSA-OAEP-256' => [KeyEncryptionAlgorithm::RsaOaep256, [KeyType::Rsa], false, null, false];
        yield 'ECDH-ES' => [KeyEncryptionAlgorithm::EcdhEs, $ec, true, null, false];
        yield 'ECDH-ES+A128KW' => [KeyEncryptionAlgorithm::EcdhEsA128Kw, $ec, true, null, false];
        yield 'ECDH-ES+A192KW' => [KeyEncryptionAlgorithm::EcdhEsA192Kw, $ec, true, null, false];
        yield 'ECDH-ES+A256KW' => [KeyEncryptionAlgorithm::EcdhEsA256Kw, $ec, true, null, false];
        yield 'A128KW' => [KeyEncryptionAlgorithm::A128Kw, [KeyType::Octet], false, 128, true];
        yield 'A192KW' => [KeyEncryptionAlgorithm::A192Kw, [KeyType::Octet], false, 192, true];
        yield 'A256KW' => [KeyEncryptionAlgorithm::A256Kw, [KeyType::Octet], false, 256, true];
        yield 'A128GCMKW' => [KeyEncryptionAlgorithm::A128GcmKw, [KeyType::Octet], false, 128, true];
        yield 'A192GCMKW' => [KeyEncryptionAlgorithm::A192GcmKw, [KeyType::Octet], false, 192, true];
        yield 'A256GCMKW' => [KeyEncryptionAlgorithm::A256GcmKw, [KeyType::Octet], false, 256, true];
        yield 'dir' => [KeyEncryptionAlgorithm::Direct, [KeyType::Octet], false, null, true];
    }

    /**
     * @param list<KeyType> $keyTypes
     */
    #[Test]
    #[DataProvider('properties')]
    public function itDescribesEachAlgorithm(
        KeyEncryptionAlgorithm $algorithm,
        array $keyTypes,
        bool $hasCurves,
        ?int $symmetricKeySize,
        bool $symmetric,
    ): void {
        self::assertSame($keyTypes, $algorithm->keyTypes());
        self::assertSame($hasCurves, $algorithm->curves() !== null);
        self::assertSame($symmetricKeySize, $algorithm->symmetricKeySize());
        self::assertSame($symmetric, $algorithm->isSymmetric());
    }

    #[Test]
    public function keyAgreementAllowsNistAndMontgomeryCurves(): void
    {
        self::assertSame(['P-256', 'P-384', 'P-521', 'X25519', 'X448'], KeyEncryptionAlgorithm::EcdhEs->curves());
    }
}
