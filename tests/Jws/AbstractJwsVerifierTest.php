<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Jws;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\AlgorithmNotAllowedException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use Sritterkh\Jose\Exception\SignatureVerificationFailedException;
use Sritterkh\Jose\Exception\UnsupportedAlgorithmException;
use Sritterkh\Jose\Exception\UnsupportedCriticalHeaderException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jws\AbstractJwsVerifier;
use Sritterkh\Jose\Jws\VerifiedJws;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Tests\Fixtures\HmacJwsSigner;
use Sritterkh\Jose\Tests\Fixtures\HmacJwsVerifier;
use Sritterkh\Jose\Tests\Fixtures\TestKeys;

#[CoversClass(AbstractJwsVerifier::class)]
#[CoversClass(VerifiedJws::class)]
#[CoversClass(AlgorithmNotAllowedException::class)]
#[CoversClass(KeyNotFoundException::class)]
final class AbstractJwsVerifierTest extends TestCase
{
    private HmacJwsVerifier $verifier;
    private Jwk $key;

    protected function setUp(): void
    {
        $this->verifier = new HmacJwsVerifier();
        $this->key = Jwk::fromArray(TestKeys::RFC7515_HS256);
    }

    #[Test]
    public function itVerifiesTheRfc7515AppendixA1Example(): void
    {
        $verified = $this->verifier->verify(TestKeys::RFC7515_HS256_JWS, new JwkSet($this->key), [SignatureAlgorithm::HS256]);

        self::assertSame(SignatureAlgorithm::HS256, $verified->algorithm);
        self::assertSame($this->key, $verified->key);
        self::assertSame(['typ' => 'JWT', 'alg' => 'HS256'], $verified->header);
        self::assertSame(['iss' => 'joe', 'exp' => 1300819380, 'http://example.com/is_root' => true], $verified->claims());
    }

    #[Test]
    public function algorithmsOutsideTheAllowListAreRejectedBeforeAnyKeyIsTried(): void
    {
        try {
            $this->verifier->verify(TestKeys::RFC7515_HS256_JWS, new JwkSet($this->key), [SignatureAlgorithm::RS256, SignatureAlgorithm::ES256]);
            self::fail('Expected an exception.');
        } catch (AlgorithmNotAllowedException $e) {
            self::assertStringContainsString('"HS256" is not allowed. Allowed algorithms: RS256, ES256.', $e->getMessage());
        }

        self::assertSame([], $this->verifier->triedKeys);
    }

    #[Test]
    public function anEmptyAllowListRejectsEverything(): void
    {
        $this->expectException(AlgorithmNotAllowedException::class);
        $this->expectExceptionMessage('(none)');

        $this->verifier->verify(TestKeys::RFC7515_HS256_JWS, new JwkSet($this->key), []);
    }

    #[Test]
    public function unsecuredJwsAreRejected(): void
    {
        $this->expectException(UnsupportedAlgorithmException::class);

        $this->verifier->verify(Base64Url::encode('{"alg":"none"}') . '.e30.c2ln', new JwkSet($this->key), [SignatureAlgorithm::HS256]);
    }

    #[Test]
    public function malformedTokensAreRejected(): void
    {
        $this->expectException(MalformedTokenException::class);

        $this->verifier->verify('not-a-jws', new JwkSet($this->key), [SignatureAlgorithm::HS256]);
    }

    #[Test]
    public function unknownCriticalHeadersAreRejected(): void
    {
        $token = $this->sign(['crit' => ['b64'], 'b64' => false]);

        $this->expectException(UnsupportedCriticalHeaderException::class);

        $this->verifier->verify($token, new JwkSet($this->key), [SignatureAlgorithm::HS256]);
    }

    #[Test]
    public function criticalHeadersUnderstoodByTheCallerAreAccepted(): void
    {
        $token = $this->sign(['crit' => ['urn:example:ext'], 'urn:example:ext' => 1]);

        $verified = $this->verifier->verify($token, new JwkSet($this->key), [SignatureAlgorithm::HS256], ['urn:example:ext']);

        self::assertSame(1, $verified->header['urn:example:ext']);
    }

    #[Test]
    public function aMissingKeyIsReportedSeparatelyFromAnInvalidSignature(): void
    {
        $token = $this->sign(['kid' => 'rotated-key']);

        $this->expectException(KeyNotFoundException::class);
        $this->expectExceptionMessage('"rotated-key"');

        $this->verifier->verify($token, new JwkSet($this->key->withKeyId('old-key')), [SignatureAlgorithm::HS256]);
    }

    #[Test]
    public function keysOfTheWrongTypeAreNeverTried(): void
    {
        $this->expectException(KeyNotFoundException::class);
        $this->expectExceptionMessage('No key suitable for algorithm "HS256"');

        $this->verifier->verify(TestKeys::RFC7515_HS256_JWS, new JwkSet(Jwk::fromArray(TestKeys::RFC7638_RSA)), [SignatureAlgorithm::HS256]);
    }

    #[Test]
    public function allCandidateKeysAreTriedWhenTheHeaderHasNoKeyId(): void
    {
        $wrongKey = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(str_repeat('x', 64))]);

        $verified = $this->verifier->verify(TestKeys::RFC7515_HS256_JWS, new JwkSet($wrongKey, $this->key), [SignatureAlgorithm::HS256]);

        self::assertSame($this->key, $verified->key);
        self::assertSame([$wrongKey, $this->key], $this->verifier->triedKeys);
    }

    #[Test]
    public function aTamperedPayloadFailsVerification(): void
    {
        [$header, , $signature] = explode('.', TestKeys::RFC7515_HS256_JWS);
        $tampered = $header . '.' . Base64Url::encode('{"iss":"mallory"}') . '.' . $signature;

        $this->expectException(SignatureVerificationFailedException::class);

        $this->verifier->verify($tampered, new JwkSet($this->key), [SignatureAlgorithm::HS256]);
    }

    /**
     * @param array<string, mixed> $header
     */
    private function sign(array $header): string
    {
        return new HmacJwsSigner()->sign('{}', $this->key, SignatureAlgorithm::HS256, $header);
    }
}
