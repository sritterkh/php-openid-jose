<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Algorithm;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Jwk\KeyType;

#[CoversClass(SignatureAlgorithm::class)]
#[CoversClass(UnsupportedAlgorithmException::class)]
final class SignatureAlgorithmTest extends TestCase
{
    #[Test]
    public function itReadsTheAlgorithmFromAHeader(): void
    {
        self::assertSame(SignatureAlgorithm::PS256, SignatureAlgorithm::fromHeader(['alg' => 'PS256']));
    }

    #[Test]
    #[TestWith(['none'])]
    #[TestWith(['None'])]
    #[TestWith(['rs256'])]
    #[TestWith(['RSA-OAEP'])]
    #[TestWith(['ES256K'])]
    public function itRejectsUnsupportedAlgorithms(string $algorithm): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);
        $this->expectExceptionMessage(\sprintf('"%s"', $algorithm));

        SignatureAlgorithm::fromHeader(['alg' => $algorithm]);
    }

    /**
     * @param array<string, mixed> $header
     */
    #[Test]
    #[TestWith([[]])]
    #[TestWith([['alg' => 256]])]
    #[TestWith([['alg' => null]])]
    public function itRejectsMissingOrNonStringAlgorithms(array $header): void
    {
        $this->expectException(MalformedTokenException::class);

        SignatureAlgorithm::fromHeader($header);
    }

    /**
     * @return iterable<string, array{SignatureAlgorithm, KeyType, list<string>|null, string, int|null}>
     */
    public static function properties(): iterable
    {
        yield 'RS256' => [SignatureAlgorithm::RS256, KeyType::Rsa, null, 'sha256', 2048];
        yield 'RS384' => [SignatureAlgorithm::RS384, KeyType::Rsa, null, 'sha384', 2048];
        yield 'RS512' => [SignatureAlgorithm::RS512, KeyType::Rsa, null, 'sha512', 2048];
        yield 'PS256' => [SignatureAlgorithm::PS256, KeyType::Rsa, null, 'sha256', 2048];
        yield 'PS384' => [SignatureAlgorithm::PS384, KeyType::Rsa, null, 'sha384', 2048];
        yield 'PS512' => [SignatureAlgorithm::PS512, KeyType::Rsa, null, 'sha512', 2048];
        yield 'ES256' => [SignatureAlgorithm::ES256, KeyType::EllipticCurve, ['P-256'], 'sha256', null];
        yield 'ES384' => [SignatureAlgorithm::ES384, KeyType::EllipticCurve, ['P-384'], 'sha384', null];
        yield 'ES512' => [SignatureAlgorithm::ES512, KeyType::EllipticCurve, ['P-521'], 'sha512', null];
        yield 'EdDSA' => [SignatureAlgorithm::EdDSA, KeyType::OctetKeyPair, ['Ed25519', 'Ed448'], 'sha512', null];
        yield 'Ed25519' => [SignatureAlgorithm::Ed25519, KeyType::OctetKeyPair, ['Ed25519'], 'sha512', null];
        yield 'HS256' => [SignatureAlgorithm::HS256, KeyType::Octet, null, 'sha256', 256];
        yield 'HS384' => [SignatureAlgorithm::HS384, KeyType::Octet, null, 'sha384', 384];
        yield 'HS512' => [SignatureAlgorithm::HS512, KeyType::Octet, null, 'sha512', 512];
    }

    /**
     * @param list<string>|null $curves
     */
    #[Test]
    #[DataProvider('properties')]
    public function itDescribesEachAlgorithm(
        SignatureAlgorithm $algorithm,
        KeyType $keyType,
        ?array $curves,
        string $hash,
        ?int $minimumKeySize,
    ): void {
        self::assertSame($keyType, $algorithm->keyType());
        self::assertSame($curves, $algorithm->curves());
        self::assertSame($hash, $algorithm->hashAlgorithm());
        self::assertSame($minimumKeySize, $algorithm->minimumKeySize());
        self::assertSame($keyType === KeyType::Octet, $algorithm->isSymmetric());
    }
}
