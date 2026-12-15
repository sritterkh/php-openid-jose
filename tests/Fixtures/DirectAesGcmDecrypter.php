<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

use LogicException;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Jwe\AbstractJweDecrypter;
use Sritterkh\Jose\Jwk\Jwk;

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
