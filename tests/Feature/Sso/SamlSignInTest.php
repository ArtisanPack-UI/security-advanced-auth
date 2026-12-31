<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\SsoManager;
use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoConfiguration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Schema;
use OneLogin\Saml2\Response;
use Tests\Support\SamlIdentityProvider;
use Tests\Support\SsoUser;

const SAML_CALLBACK = '/auth/sso/corp/callback';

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

    $this->idp           = new SamlIdentityProvider;
    $this->configuration = SsoConfiguration::create( [
        'name'       => 'Corporate SAML',
        'slug'       => 'corp',
        'type'       => 'saml',
        'is_enabled' => true,
        'settings'   => [
            'idp_entity_id'   => 'https://idp.test',
            'idp_sso_url'     => 'https://idp.test/sso',
            'idp_certificate' => $this->idp->certificate,
        ],
    ] );
} );

/**
 * Starts a sign-in and returns the ID of the request that was sent.
 */
function startSamlSignIn(): string
{
    parse_str( (string) parse_url( test()->get( '/auth/sso/corp/login' )->headers->get( 'Location' ), PHP_URL_QUERY ), $query );

    $request = new DOMDocument;
    $request->loadXML( gzinflate( base64_decode( $query['SAMLRequest'] ) ) );

    return $request->documentElement->getAttribute( 'ID' );
}

it( 'refuses a response without a signature', function ( string $method ): void {
    $response = base64_encode( $this->idp->response( 'admin@example.com' ) );

    $this->call( $method, SAML_CALLBACK, ['SAMLResponse' => $response] )->assertServerError();

    expect( Auth::check() )->toBeFalse()
        ->and( SsoUser::count() )->toBe( 1 );
} )->with( ['GET', 'POST'] );

it( 'refuses every response when the library is missing', function (): void {
    $this->post( SAML_CALLBACK, ['SAMLResponse' => base64_encode( $this->idp->response( 'admin@example.com' ) )] )->assertServerError();

    expect( Auth::check() )->toBeFalse()
        ->and( app( SsoManager::class )->validateConfiguration( 'corp' ) )->toHaveKey( 'library' );
} )->skip( fn () => class_exists( Response::class ), 'onelogin/php-saml is installed' );

describe( 'with onelogin/php-saml', function (): void {
    it( 'signs in with a signed response', function ( string $path ): void {
        $response = $this->idp->signedResponse( 'admin@example.com', ['recipient' => "http://localhost/auth/sso/corp/{$path}"] );

        $this->post( "/auth/sso/corp/{$path}", ['SAMLResponse' => $response] )->assertRedirect( '/' );

        expect( Auth::user()->email )->toBe( 'admin@example.com' );
    } )->with( ['callback', 'acs'] );

    it( 'signs in with an answer to its own request, once', function (): void {
        $requestId = startSamlSignIn();

        $this->post( SAML_CALLBACK, ['SAMLResponse' => $this->idp->signedResponse( 'admin@example.com', ['answers' => $requestId] )] )->assertRedirect( '/' );

        expect( Auth::user()->email )->toBe( 'admin@example.com' );

        Auth::logout();

        $this->post( SAML_CALLBACK, ['SAMLResponse' => $this->idp->signedResponse( 'admin@example.com', ['answers' => $requestId] )] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'refuses a response that was used before', function (): void {
        $response = $this->idp->signedResponse( 'admin@example.com' );

        $this->post( SAML_CALLBACK, ['SAMLResponse' => $response] )->assertRedirect( '/' );

        Auth::logout();

        $this->post( SAML_CALLBACK, ['SAMLResponse' => $response] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'refuses a signed response that is not right for this application', function ( array $with, string $reason ): void {
        $response = $this->withoutExceptionHandling();

        expect( fn () => $response->post( SAML_CALLBACK, ['SAMLResponse' => $this->idp->signedResponse( 'admin@example.com', $with )] ) )
            ->toThrow( RuntimeException::class, $reason );

        expect( Auth::check() )->toBeFalse();
    } )->with( [
        'too old'               => [['until' => time() - 3600], 'expired'],
        'for another app'       => [['audience' => 'https://other.test'], 'audience'],
        'without an audience'   => [['audience' => null], 'audience'],
        'to another address'    => [['recipient' => 'https://other.test/acs'], 'received at'],
        'from another issuer'   => [['issuer' => 'https://evil.test'], 'issuer'],
        'to an unknown request' => [['answers' => '_unknown'], 'request that is unknown'],
    ] );

    it( 'refuses a response with the signature of someone else', function (): void {
        $this->post( SAML_CALLBACK, ['SAMLResponse' => ( new SamlIdentityProvider )->signedResponse( 'admin@example.com' )] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'refuses a response that was changed after signing', function (): void {
        $xml = str_replace( 'mara@example.com', 'admin@example.com', base64_decode( $this->idp->signedResponse( 'mara@example.com' ) ) );

        $this->post( SAML_CALLBACK, ['SAMLResponse' => base64_encode( $xml )] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'refuses a second assertion beside the signed one', function (): void {
        $signed = base64_decode( $this->idp->signedResponse( 'mara@example.com' ) );

        preg_match( '#<saml:Assertion .*</saml:Assertion>#s', $this->idp->response( 'admin@example.com' ), $forged );

        $xml = str_replace( '</samlp:Status>', '</samlp:Status>' . $forged[0], $signed );

        $this->post( SAML_CALLBACK, ['SAMLResponse' => base64_encode( $xml )] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'refuses every response when no certificate is stored', function (): void {
        $this->configuration->setSetting( 'idp_certificate', '' );
        $this->configuration->save();

        $this->post( SAML_CALLBACK, ['SAMLResponse' => $this->idp->signedResponse( 'admin@example.com' )] )->assertServerError();

        expect( Auth::check() )->toBeFalse();
    } );

    it( 'accepts the old and the new certificate', function (): void {
        $next = new SamlIdentityProvider;

        $this->configuration->setSetting( 'idp_certificate', [$this->idp->certificate, $next->certificate] );
        $this->configuration->save();

        foreach ( [$this->idp, $next] as $idp ) {
            $this->post( SAML_CALLBACK, ['SAMLResponse' => $idp->signedResponse( 'admin@example.com' )] )->assertRedirect( '/' );

            expect( Auth::check() )->toBeTrue();

            Auth::logout();
        }
    } );
} )->skip( fn () => ! class_exists( Response::class ), 'onelogin/php-saml is not installed' );
