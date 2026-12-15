<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use Sritterkh\Jose\Exception\MalformedTokenException;

/**
 * A parsed, NOT verified JWS in compact serialization (RFC 7515, section 7.1).
 *
 * Use this to inspect the header (e.g. "kid", "typ") before verification. Never trust the payload of an
 * instance of this class; obtain a {@see \Sritterkh\Jose\Jws\VerifiedJws} from a verifier instead.
 */
final class CompactJws
{
    /**
     * @param array<string, mixed> $header
     */
    private function __construct(
        public readonly array $header,
        public readonly string $encodedHeader,
        public readonly string $payload,
        public readonly string $encodedPayload,
        public readonly string $signature,
    ) {}

    /**
     * @throws MalformedTokenException
     */
    public static function fromString(string $token): self
    {
        $segments = explode('.', $token);
        if (\count($segments) !== 3) {
            throw new MalformedTokenException('A compact JWS must consist of exactly three segments.');
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $segments;
        if ($encodedHeader === '' || $encodedSignature === '') {
            throw new MalformedTokenException('A compact JWS must have a header and a signature.');
        }

        $header = Json::decodeObject(Base64Url::decode($encodedHeader));
        Header::assertWellFormed($header);

        return new self(
            $header,
            $encodedHeader,
            Base64Url::decode($encodedPayload),
            $encodedPayload,
            Base64Url::decode($encodedSignature),
        );
    }

    /**
     * The JWS Signing Input: ASCII(BASE64URL(header) || '.' || BASE64URL(payload)).
     */
    public function signingInput(): string
    {
        return $this->encodedHeader . '.' . $this->encodedPayload;
    }

    public function keyId(): ?string
    {
        return Header::keyId($this->header);
    }
}
