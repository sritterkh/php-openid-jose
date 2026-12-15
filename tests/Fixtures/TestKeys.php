<?php

declare(strict_types=1);

namespace Sritterkh\Jose\Tests\Fixtures;

/**
 * Keys published in RFCs, so tests can be checked against the official examples.
 */
final class TestKeys
{
    /** RFC 7638, section 3.1: RSA public key with a 2048 bit modulus. */
    public const RFC7638_RSA = [
        'kty' => 'RSA',
        'n' => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
        'e' => 'AQAB',
        'alg' => 'RS256',
        'kid' => '2011-04-29',
    ];

    public const RFC7638_THUMBPRINT = 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs';

    /** RFC 7515, appendix A.1: HMAC key for HS256. */
    public const RFC7515_HS256 = [
        'kty' => 'oct',
        'k' => 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow',
    ];

    /** RFC 7515, appendix A.1: the resulting JWS. */
    public const RFC7515_HS256_JWS = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    /** RFC 7515, appendix A.3: P-256 key pair for ES256. */
    public const RFC7515_ES256 = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
        'd' => 'jpsQnnGQmL-YBIffH1136cLvNs1ZBEyWjQUAE6WzGvs',
    ];

    /** RFC 8037, appendix A.1: Ed25519 key pair. */
    public const RFC8037_ED25519 = [
        'kty' => 'OKP',
        'crv' => 'Ed25519',
        'd' => 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
        'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    ];

    /** RFC 8037, appendix A.3: thumbprint of the Ed25519 key. */
    public const RFC8037_THUMBPRINT = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k';

    private function __construct() {}
}
