<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * A JWE could not be decrypted with any of the candidate keys.
 *
 * The message is intentionally generic to avoid creating a decryption oracle.
 */
final class DecryptionFailedException extends RuntimeException implements JoseException {}
