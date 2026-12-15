<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

use LogicException;
use Sritterkh\Jose\Jwe\AbstractJweEncrypter;
use Sritterkh\Jose\Jwk\Jwk;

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
