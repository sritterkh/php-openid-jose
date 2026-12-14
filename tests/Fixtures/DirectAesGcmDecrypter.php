<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Fixtures;

use Authwerk\Jose\Algorithm\ContentEncryptionAlgorithm;
use Authwerk\Jose\Algorithm\KeyEncryptionAlgorithm;
use Authwerk\Jose\Jwe\AbstractJweDecrypter;
use Authwerk\Jose\Jwk\Jwk;
use LogicException;

final class DirectAesGcmDecrypter extends AbstractJweDecrypter
{
    protected function decryptWithKey(
        string $token,
        Jwk $key,
        KeyEncryptionAlgorithm $algorithm,
        ContentEncryptionAlgorithm $contentAlgorithm,
    ): ?string {
        $secret = $key->decodedMember('k') ?? throw new LogicException('Direct encryption keys always have a "k" member.');

        return DirectAesGcmJwe::decrypt($token, $secret);
    }
}
