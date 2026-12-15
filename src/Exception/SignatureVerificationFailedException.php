<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Exception;

use RuntimeException;

/**
 * The signature of a JWS could not be verified with any of the candidate keys.
 */
final class SignatureVerificationFailedException extends RuntimeException implements JoseException {}
