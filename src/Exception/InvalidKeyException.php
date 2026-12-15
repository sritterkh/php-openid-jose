<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use InvalidArgumentException;

/**
 * A JSON Web Key or JWK Set is invalid or not usable for the requested operation.
 */
final class InvalidKeyException extends InvalidArgumentException implements JoseException {}
