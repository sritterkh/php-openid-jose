<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Jws;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\Serialization\Header;
use Sritterkh\Jose\Serialization\Json;

/**
 * Implements header handling and key checks for {@see JwsSigner}; backends only provide the signature primitive.
 */
abstract class AbstractJwsSigner implements JwsSigner
{
    final public function sign(string $payload, Jwk $key, SignatureAlgorithm $algorithm, array $header = []): string
    {
        if (KeySelector::forSigning(new JwkSet($key), $algorithm) === []) {
            throw new InvalidKeyException(\sprintf('The key is not a private key permitted for signing with "%s".', $algorithm->value));
        }

        $header = ['alg' => $algorithm->value] + $header;
        if (!\array_key_exists('kid', $header) && $key->keyId() !== null) {
            $header['kid'] = $key->keyId();
        }
        Header::assertWellFormed($header);

        $signingInput = Base64Url::encode(Json::encode($header)) . '.' . Base64Url::encode($payload);

        return $signingInput . '.' . Base64Url::encode($this->createSignature($signingInput, $key, $algorithm));
    }

    /**
     * Computes the raw signature or MAC over the JWS Signing Input. The key has already been checked.
     */
    abstract protected function createSignature(string $signingInput, Jwk $key, SignatureAlgorithm $algorithm): string;
}
