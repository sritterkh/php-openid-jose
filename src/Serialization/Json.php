<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Serialization;

use JsonException;
use Sritterkh\Jose\Exception\MalformedTokenException;
use stdClass;

/**
 * Strict JSON helpers for JOSE headers and payloads.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class Json
{
    private function __construct() {}

    /**
     * Decodes a JSON text that must be an object (RFC 7515 section 4: a JOSE header is a JSON object).
     *
     * @throws MalformedTokenException
     *
     * @return array<string, mixed>
     */
    public static function decodeObject(string $json): array
    {
        try {
            $decoded = json_decode($json, false, 512, \JSON_THROW_ON_ERROR | \JSON_BIGINT_AS_STRING);
        } catch (JsonException $e) {
            throw new MalformedTokenException('The value is not valid JSON.', 0, $e);
        }

        if (!$decoded instanceof stdClass) {
            throw new MalformedTokenException('The JSON value is not an object.');
        }

        /** @var array<string, mixed> $array round-trip to associative arrays after the object check */
        $array = json_decode($json, true, 512, \JSON_THROW_ON_ERROR | \JSON_BIGINT_AS_STRING);

        return $array;
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @throws MalformedTokenException
     */
    public static function encode(array $data): string
    {
        try {
            return json_encode($data, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new MalformedTokenException('The value cannot be encoded as JSON.', 0, $e);
        }
    }
}
