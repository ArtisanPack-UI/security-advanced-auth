<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoConfiguration;
use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoIdentity;
use Firebase\JWT\JWT;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Tests\Support\OidcIdentityProvider;
use Tests\Support\SsoUser;

beforeEach( function (): void {
    Schema::create( 'users', function ( Blueprint $table ): void {
        $table->id();
        $table->string( 'name' )->nullable();
        $table->string( 'email' )->unique();
        $table->timestamp( 'email_verified_at' )->nullable();
        $table->timestamps();
    } );

    $this->artisan( 'migrate' );

    config( [
        'app.url'                    => 'http://localhost',
        'auth.providers.users.model' => SsoUser::class,
    ] );

    SsoUser::create( ['name' => 'Admin', 'email' => 'admin@example.com'] );

    $this->idp           = new OidcIdentityProvider;
    $this->configuration = SsoConfiguration::create( [
        'name'       => 'Corporate OIDC',
        'slug'       => 'corp',
        'type'       => 'oidc',
        'is_enabled' => true,
        'settings'   => [
            'issuer_url'    => 'https://op.test',
            'client_id'     => 'client',
            'client_secret' => 'secret',
        ],
    ] );
} );

/**
 * Signs in: goes to the provider and comes back with a code.
 *
 * @param  array<string, mixed>|Closure  $token     The claims, or a function that gets the nonce and returns the token.
 * @param  array<string, mixed>|null     $userInfo  By default the same person, without details.
 */
function oidcSignIn( Closure|array $token = [], ?array $userInfo = null ): TestResponse
{
    test()->get( '/auth/sso/corp/login' );

    $nonce               = session( 'sso.oidc.corp.nonce' );
    $idp                 = test()->idp;
    $idp->idToken        = $token instanceof Closure ? $token( $nonce ) : $idp->token( $token + ['nonce' => $nonce] );
    $idp->userInfo       = $userInfo ?? ['sub' => 'user-1'];

    return test()->get( '/auth/sso/corp/callback?code=code&state=' . session( 'sso.oidc.corp.state' ) );
}

const ADMIN = ['email' => 'admin@example.com', 'email_verified' => true];

it( 'signs in with a verified token and address', function (): void {
    oidcSignIn( ADMIN )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'admin@example.com' )
        ->and( SsoIdentity::sole()->idp_user_id )->toBe( 'user-1' );
} );

it( 'takes the address from the userinfo endpoint', function (): void {
    oidcSignIn( [], ['sub' => 'user-1', 'email' => 'admin@example.com', 'email_verified' => 'true'] )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'admin@example.com' );
} );

it( 'signs in with a token that has an elliptic curve signature', function (): void {
    $this->idp->useEllipticCurve();

    oidcSignIn( ADMIN )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'admin@example.com' );
} );

it( 'signs in without a userinfo endpoint', function (): void {
    $this->idp->discovery = ['userinfo_endpoint' => null];

    oidcSignIn( ADMIN )->assertRedirect( '/' );

    expect( Auth::check() )->toBeTrue();
} );

it( 'refuses a token that is not signed by the provider', function ( Closure $forge ): void {
    oidcSignIn( fn ( string $nonce ): string => $forge( test()->idp, ADMIN + ['nonce' => $nonce] ), ['sub' => 'user-1'] + ADMIN )->assertServerError();

    expect( Auth::check() )->toBeFalse()
        ->and( SsoIdentity::count() )->toBe( 0 );
} )->with( [
    'wrong signature'                   => [fn ( $idp, $claims ) => substr( $idp->token( $claims ), 0, -8 ) . 'AAAAAAAA'],
    'no signature'                      => [fn ( $idp, $claims ) => JWT::urlsafeB64Encode( '{"alg":"none"}' ) . '.' . JWT::urlsafeB64Encode( json_encode( $idp->claims( $claims ) ) ) . '.'],
    'key of someone else'               => [fn ( $idp, $claims ) => JWT::encode( $idp->claims( $claims ), openssl_pkey_new( ['private_key_bits' => 2048] ), 'RS256', 'key-1' )],
    'public key as a shared secret'     => [fn ( $idp, $claims ) => JWT::encode( $idp->claims( $claims ), $idp->publicKey(), 'HS256', 'key-1' )],
    'changed after signing'             => [function ( $idp, $claims ) {
        [$header, , $signature] = explode( '.', $idp->token( ['sub' => 'other'] + $claims ) );

        return $header . '.' . JWT::urlsafeB64Encode( json_encode( $idp->claims( $claims ) ) ) . '.' . $signature;
    }],
    'not a token'                       => [fn () => 'nonsense'],
    'missing'                           => [fn () => ''],
] );

it( 'refuses a signed token that is not right for this sign-in', function ( array $claims, string $reason ): void {
    $this->withoutExceptionHandling();

    expect( fn () => oidcSignIn( $claims + ADMIN ) )->toThrow( RuntimeException::class, $reason );

    expect( Auth::check() )->toBeFalse();
} )->with( [
    'other issuer'                => [['iss' => 'https://evil.test'], 'issuer mismatch'],
    'other audience'              => [['aud' => 'other'], 'audience mismatch'],
    'asked for by another client' => [['aud' => ['client', 'other'], 'azp' => 'other'], 'another client'],
    'several audiences, no azp'   => [['aud' => ['client', 'other']], 'another client'],
    'too old'                     => [['iat' => time() - 7200, 'exp' => time() - 3600], 'Expired'],
    'without an end'              => [['exp' => null], 'no expiration'],
    'not valid yet'               => [['nbf' => time() + 3600], 'could not be verified'],
    'other nonce'                 => [['nonce' => 'other'], 'nonce mismatch'],
    'without a nonce'             => [['nonce' => null], 'nonce mismatch'],
    'without a subject'           => [['sub' => null], 'no subject'],
] );

it( 'refuses userinfo about someone else', function ( array $userInfo ): void {
    oidcSignIn( [], $userInfo + ADMIN )->assertServerError();

    expect( Auth::check() )->toBeFalse();
} )->with( [
    'another subject' => [['sub' => 'someone-else']],
    'no subject'      => [[]],
] );

it( 'does not sign in to an existing account by an address that is not verified', function ( array $claims, array $userInfo ): void {
    oidcSignIn( $claims, ['sub' => 'user-1'] + $userInfo )->assertServerError();

    expect( Auth::check() )->toBeFalse()
        ->and( SsoIdentity::count() )->toBe( 0 );
} )->with( [
    'not verified'                          => [['email' => 'admin@example.com', 'email_verified' => false], []],
    'not said'                              => [['email' => 'admin@example.com'], []],
    'another address was the verified one'  => [['email' => 'mara@example.com', 'email_verified' => true], ['email' => 'admin@example.com']],
] );

it( 'does not take "verified" from the email claim for an address in another claim', function (): void {
    $this->configuration->update( ['attribute_mapping' => ['email' => 'upn']] );

    oidcSignIn( ['upn' => 'admin@example.com', 'email' => 'mara@example.com', 'email_verified' => true] )->assertServerError();

    expect( Auth::check() )->toBeFalse();
} );

it( 'uses an address that the application chose to trust', function (): void {
    $this->configuration->setSetting( 'trust_email', true );
    $this->configuration->save();

    oidcSignIn( ['email' => 'admin@example.com'] )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'admin@example.com' );
} );

it( 'finds a linked person without looking at the address', function (): void {
    SsoUser::first()->linkSsoIdentity( 'corp', 'user-1', null, [], null );

    oidcSignIn( ['email' => 'other@example.com'] )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'admin@example.com' );
} );

it( 'marks a new address as verified only when it is', function ( array $claims, bool $verified ): void {
    oidcSignIn( ['email' => 'mara@example.com'] + $claims )->assertRedirect( '/' );

    expect( Auth::user()->email )->toBe( 'mara@example.com' )
        ->and( null !== Auth::user()->email_verified_at )->toBe( $verified );
} )->with( [
    'verified'     => [['email_verified' => true], true],
    'not verified' => [[], false],
] );

it( 'follows the provider to a new key and keeps the keys in the cache', function (): void {
    foreach ( [['key-1', 1], ['key-1', 1], ['key-2', 2]] as [$keyId, $requests] ) {
        if ( $keyId !== $this->idp->keyId ) {
            $this->idp->rotateKey( $keyId );
        }

        oidcSignIn( ADMIN )->assertRedirect( '/' );

        expect( Auth::check() )->toBeTrue()
            ->and( $this->idp->keyRequests )->toBe( $requests );

        Auth::logout();
    }
} );

it( 'refuses keys that are not for signing', function ( array $key ): void {
    $this->idp->publishedKey = $key;

    oidcSignIn( ADMIN )->assertServerError();

    expect( Auth::check() )->toBeFalse();
} )->with( [
    'for encryption'        => [['use' => 'enc']],
    'for another algorithm' => [['alg' => 'RS512']],
    'broken'                => [['n' => null]],
] );

it( 'refuses every token when the provider names no keys', function (): void {
    $this->idp->discovery = ['jwks_uri' => null];

    oidcSignIn( ADMIN )->assertServerError();

    expect( Auth::check() )->toBeFalse();
} );

it( 'leaves the clock tolerance of the library as it was', function (): void {
    JWT::$leeway = 7;

    oidcSignIn( ADMIN )->assertRedirect( '/' );

    expect( JWT::$leeway )->toBe( 7 );

    JWT::$leeway = 0;
} );
