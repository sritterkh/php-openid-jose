<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * A JOSE backend failed for a reason not covered by a more specific exception (e.g. missing PHP extension).
 *
 * Adapters wrap backend-specific exceptions in this type, so callers never depend on a concrete backend.
 */
final class JoseOperationFailedException extends RuntimeException implements JoseException {}
