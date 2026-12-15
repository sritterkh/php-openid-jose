<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use InvalidArgumentException;

/**
 * The input is not a syntactically valid JOSE object (wrong number of segments, invalid Base64url, invalid JSON, ...).
 */
final class MalformedTokenException extends InvalidArgumentException implements JoseException {}
