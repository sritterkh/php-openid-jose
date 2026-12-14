<?php

declare(strict_types=1);

namespace Authwerk\Jose\Exception;

use Throwable;

/**
 * Marker interface implemented by every exception thrown by Authwerk JOSE components.
 *
 * Messages are meant for developers and logs. They never contain key material, but they may contain
 * header values of the token being processed. Do not show them to end users unfiltered.
 */
interface JoseException extends Throwable {}
