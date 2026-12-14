<?php

declare(strict_types=1);

namespace Authwerk\Jose\Tests\Fixtures;

use Authwerk\Jose\Jwe\AbstractJweEncrypter;
use Authwerk\Jose\Jwk\Jwk;
use LogicException;

final class DirectAesGcmEncrypter extends AbstractJweEncrypter
{
    /** @var array<string, mixed>|null */
    public ?array $lastHeader = null;

    protected function encryptWithKey(string $plaintext, array $header, Jwk $recipientKey): string
    {
        $this->lastHeader = $header;
        $secret = $recipientKey->decodedMember('k') ?? throw new LogicException('Direct encryption keys always have a "k" member.');

        return DirectAesGcmJwe::encrypt($plaintext, $header, $secret);
    }
}
