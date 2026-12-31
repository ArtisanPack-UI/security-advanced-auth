<?php

declare( strict_types=1 );

namespace Tests\Support;

use Firebase\JWT\JWT;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use OpenSSLAsymmetricKey;

/**
 * An OpenID Connect provider at https://op.test, for tests.
 *
 * @since 1.0.2
 */
class OidcIdentityProvider
{
    /**
     * The token endpoint's answer. Without an ID token when null.
     */
    public ?string $idToken = null;

    /**
     * The userinfo endpoint's answer.
     *
     * @var array<string, mixed>
     */
    public array $userInfo = [];

    /**
     * What the discovery document says besides the usual, null leaves a line out.
     *
     * @var array<string, mixed>
     */
    public array $discovery = [];

    /**
     * How often the keys were asked for.
     */
    public int $keyRequests = 0;

    public string $keyId = 'key-1';

    public string $algorithm = 'RS256';

    public OpenSSLAsymmetricKey $key;

    /**
     * Members that replace those of the published key, null leaves one out.
     *
     * @var array<string, mixed>
     */
    public array $publishedKey = [];

    public function __construct()
    {
        $this->rotateKey( 'key-1' );

        Http::fake( fn ( Request $request ) => match ( parse_url( $request->url(), PHP_URL_PATH ) ) {
            '/.well-known/openid-configuration' => Http::response( array_filter( $this->discovery + [
                'issuer'                 => 'https://op.test',
                'authorization_endpoint' => 'https://op.test/authorize',
                'token_endpoint'         => 'https://op.test/token',
                'userinfo_endpoint'      => 'https://op.test/userinfo',
                'jwks_uri'               => 'https://op.test/keys',
            ] ) ),
            '/token'    => Http::response( array_filter( ['access_token' => 'access', 'id_token' => $this->idToken] ) ),
            '/userinfo' => Http::response( $this->userInfo ),
            '/keys'     => $this->keys(),
            default     => Http::response( '', 404 ),
        } );
    }

    /**
     * Start signing with a new key.
     */
    public function rotateKey( string $keyId ): void
    {
        $this->keyId = $keyId;
        $this->key   = openssl_pkey_new( ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA] );
    }

    /**
     * Sign with an elliptic curve key instead of an RSA key.
     */
    public function useEllipticCurve(): void
    {
        $this->algorithm = 'ES256';
        $this->key       = openssl_pkey_new( ['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC] );
    }

    /**
     * Sign an ID token with the current key.
     *
     * @param  array<string, mixed>  $claims  Null leaves a claim out.
     */
    public function token( array $claims ): string
    {
        return JWT::encode( $this->claims( $claims ), $this->key, $this->algorithm, $this->keyId );
    }

    /**
     * The claims of a token that is right, with changes.
     *
     * @param  array<string, mixed>  $claims
     *
     * @return array<string, mixed>
     */
    public function claims( array $claims ): array
    {
        return array_filter( $claims + [
            'iss' => 'https://op.test',
            'aud' => 'client',
            'sub' => 'user-1',
            'iat' => time(),
            'exp' => time() + 60,
        ], fn ( mixed $claim ): bool => null !== $claim );
    }

    /**
     * The public key, as PEM.
     */
    public function publicKey(): string
    {
        return openssl_pkey_get_details( $this->key )['key'];
    }

    protected function keys(): mixed
    {
        $this->keyRequests++;

        $details = openssl_pkey_get_details( $this->key );
        $encode  = fn ( string $number, int $length = 0 ): string => JWT::urlsafeB64Encode( str_pad( $number, $length, "\0", STR_PAD_LEFT ) );
        $members = isset( $details['ec'] )
            ? ['kty' => 'EC', 'crv' => 'P-256', 'x' => $encode( $details['ec']['x'], 32 ), 'y' => $encode( $details['ec']['y'], 32 )]
            : ['kty' => 'RSA', 'n' => $encode( $details['rsa']['n'] ), 'e' => $encode( $details['rsa']['e'] )];

        return Http::response( ['keys' => [
            ['kty' => 'unknown', 'kid' => 'other'],
            array_filter( $this->publishedKey + [
                'use' => 'sig',
                'kid' => $this->keyId,
            ] + $members ),
        ]] );
    }
}
