<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Jws;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\AlgorithmNotAllowedException;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Exception\MalformedTokenException;
use Authwerk\Jose\Exception\SignatureVerificationFailedException;
use Authwerk\Jose\Exception\UnsupportedAlgorithmException;
use Authwerk\Jose\Exception\UnsupportedCriticalHeaderException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\Jose\Jws\AbstractJwsVerifier;
use Authwerk\Jose\Jws\VerifiedJws;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\Jose\Tests\Fixtures\HmacJwsSigner;
use Authwerk\Jose\Tests\Fixtures\HmacJwsVerifier;
use Authwerk\Jose\Tests\Fixtures\TestKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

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
        return (new HmacJwsSigner())->sign('{}', $this->key, SignatureAlgorithm::HS256, $header);
    }
}
