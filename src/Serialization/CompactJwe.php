<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use Sritterkh\Jose\Exception\MalformedTokenException;

/**
 * A parsed, NOT decrypted JWE in compact serialization (RFC 7516, section 7.1).
 */
final class CompactJwe
{
    /**
     * @param array<string, mixed> $header
     */
    private function __construct(
        public readonly string $token,
        public readonly array $header,
    ) {}

    /**
     * @throws MalformedTokenException
     */
    public static function fromString(string $token): self
    {
        $segments = explode('.', $token);
        if (\count($segments) !== 5) {
            throw new MalformedTokenException('A compact JWE must consist of exactly five segments.');
        }

        // Validate the encoding of every segment up front, so backends only ever see well-formed input.
        foreach ($segments as $index => $segment) {
            if ($segment === '' && \in_array($index, [0, 2, 3, 4], true)) {
                throw new MalformedTokenException('A compact JWE must have a header, an IV, a ciphertext and a tag.');
            }
            Base64Url::decode($segment);
        }

        $header = Json::decodeObject(Base64Url::decode($segments[0]));
        Header::assertWellFormed($header);

        return new self($token, $header);
    }

    public function keyId(): ?string
    {
        return Header::keyId($this->header);
    }
}
