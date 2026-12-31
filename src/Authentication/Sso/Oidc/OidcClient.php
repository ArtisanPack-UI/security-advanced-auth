<?php

/**
 * OidcClient OIDC SSO class.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAdvancedAuth
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\Oidc;

use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Contracts\SsoProviderInterface;
use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\SsoUser;
use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoConfiguration;
use Exception;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;
use RuntimeException;
use Throwable;

class OidcClient implements SsoProviderInterface
{
    /**
     * The signature algorithms that are accepted, and the type of key for each.
     *
     * All of them need the private key of the identity provider.
     *
     * @since 1.0.2
     *
     * @var array<string, string>
     */
    protected const ALGORITHMS = [
        'RS256' => 'RSA',
        'RS384' => 'RSA',
        'RS512' => 'RSA',
        'ES256' => 'EC',
        'ES384' => 'EC',
        'EdDSA' => 'OKP',
    ];

    /**
     * The clock difference with the identity provider that is accepted, in seconds.
     *
     * @since 1.0.2
     */
    protected const CLOCK_SKEW = 300;

    /**
     * The SSO configuration.
     */
    protected ?SsoConfiguration $configuration = null;

    /**
     * The OIDC settings.
     *
     * @var array<string, mixed>
     */
    protected array $settings = [];

    /**
     * The discovery document cache duration in seconds.
     */
    protected int $discoveryCacheDuration = 3600;

    /**
     * Get the provider type.
     */
    public function getType(): string
    {
        return 'oidc';
    }

    /**
     * Configure the provider.
     */
    public function configure( SsoConfiguration $configuration ): self
    {
        $this->configuration = $configuration;
        $this->settings      = $configuration->settings ?? [];

        return $this;
    }

    /**
     * Get the login URL.
     */
    public function getLoginUrl( array $options = [] ): string
    {
        $discovery             = $this->getDiscoveryDocument();
        $authorizationEndpoint = $discovery['authorization_endpoint'];

        $state = Str::random( 40 );
        $nonce = Str::random( 40 );

        Session::put( "sso.oidc.{$this->configuration->slug}.state", $state );
        Session::put( "sso.oidc.{$this->configuration->slug}.nonce", $nonce );

        $scopes = $this->settings['scopes'] ?? ['openid', 'profile', 'email'];

        $params = [
            'client_id'     => $this->settings['client_id'],
            'redirect_uri'  => $this->buildCallbackUrl(),
            'response_type' => 'code',
            'scope'         => implode( ' ', $scopes ),
            'state'         => $state,
            'nonce'         => $nonce,
        ];

        // Add PKCE if enabled
        if ( $this->settings['use_pkce'] ?? false ) {
            $codeVerifier = Str::random( 128 );
            Session::put( "sso.oidc.{$this->configuration->slug}.code_verifier", $codeVerifier );

            $codeChallenge                   = rtrim( strtr( base64_encode( hash( 'sha256', $codeVerifier, true ) ), '+/', '-_' ), '=' );
            $params['code_challenge']        = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }

        return $authorizationEndpoint . '?' . http_build_query( $params );
    }

    /**
     * Handle the OIDC callback.
     */
    public function handleCallback( Request $request ): SsoUser
    {
        $code  = $request->input( 'code' );
        $state = $request->input( 'state' );

        if ( empty( $code ) ) {
            $error            = $request->input( 'error' );
            $errorDescription = $request->input( 'error_description' );
            throw new RuntimeException( "OIDC error: {$error} - {$errorDescription}" );
        }

        // Validate state
        $expectedState = Session::pull( "sso.oidc.{$this->configuration->slug}.state" );
        if ( ! $expectedState || $state !== $expectedState ) {
            throw new RuntimeException( 'Invalid state parameter' );
        }

        // Exchange code for tokens
        $tokens = $this->exchangeCodeForTokens( $code );

        // Get user info
        return $this->getUserFromTokens( $tokens );
    }

    /**
     * Get the logout URL.
     */
    public function getLogoutUrl( array $options = [] ): ?string
    {
        $discovery          = $this->getDiscoveryDocument();
        $endSessionEndpoint = $discovery['end_session_endpoint'] ?? null;

        if ( ! $endSessionEndpoint ) {
            return null;
        }

        $params = [];

        if ( ! empty( $options['id_token'] ) ) {
            $params['id_token_hint'] = $options['id_token'];
        }

        if ( ! empty( $options['post_logout_redirect_uri'] ) ) {
            $params['post_logout_redirect_uri'] = $options['post_logout_redirect_uri'];
        }

        if ( empty( $params ) ) {
            return $endSessionEndpoint;
        }

        return $endSessionEndpoint . '?' . http_build_query( $params );
    }

    /**
     * Handle the logout response.
     */
    public function handleLogout( Request $request ): bool
    {
        // OIDC RP-initiated logout typically just returns
        return true;
    }

    /**
     * Get metadata (not applicable for OIDC client).
     */
    public function getMetadata(): ?string
    {
        return null;
    }

    /**
     * Validate the configuration.
     */
    public function validateConfiguration(): array
    {
        $errors = [];

        if ( empty( $this->settings['issuer_url'] ) ) {
            $errors['issuer_url'] = 'Issuer URL is required';
        }

        if ( empty( $this->settings['client_id'] ) ) {
            $errors['client_id'] = 'Client ID is required';
        }

        if ( empty( $this->settings['client_secret'] ) ) {
            $errors['client_secret'] = 'Client Secret is required';
        }

        // Try to fetch discovery document
        if ( empty( $errors ) ) {
            try {
                $this->getDiscoveryDocument();
            } catch ( Exception $e ) {
                $errors['discovery'] = 'Failed to fetch discovery document: ' . $e->getMessage();
            }
        }

        return $errors;
    }

    /**
     * Map provider attributes.
     */
    public function mapAttributes( array $providerAttributes ): array
    {
        $mapping = $this->configuration->attribute_mapping ?? [];
        $mapped  = [];

        foreach ( $mapping as $localKey => $providerKey ) {
            if ( isset( $providerAttributes[ $providerKey ] ) ) {
                $mapped[ $localKey ] = $providerAttributes[ $providerKey ];
            }
        }

        return $mapped;
    }

    /**
     * Check if single logout is supported.
     */
    public function supportsSingleLogout(): bool
    {
        $discovery = $this->getDiscoveryDocument();

        return isset( $discovery['end_session_endpoint'] );
    }

    /**
     * Check if JIT provisioning is supported.
     */
    public function supportsJitProvisioning(): bool
    {
        return config( 'artisanpack.security-advanced-auth.sso.jit_provisioning', true );
    }

    /**
     * Clear the discovery cache.
     */
    public function clearDiscoveryCache(): void
    {
        Cache::forget( 'security_sso_oidc_discovery_' . $this->configuration->slug );
        Cache::forget( $this->keysCacheKey() );
    }

    /**
     * Get the discovery document URL.
     */
    protected function getDiscoveryUrl(): string
    {
        $issuer = $this->settings['issuer_url'] ?? '';

        return rtrim( $issuer, '/' ) . '/.well-known/openid-configuration';
    }

    /**
     * Fetch and cache the discovery document.
     *
     * @return array<string, mixed>
     */
    protected function getDiscoveryDocument(): array
    {
        $cacheKey = 'security_sso_oidc_discovery_' . $this->configuration->slug;

        return Cache::remember( $cacheKey, $this->discoveryCacheDuration, function () {
            $response = Http::get( $this->getDiscoveryUrl() );

            if ( ! $response->successful() ) {
                throw new RuntimeException( 'Failed to fetch OIDC discovery document: ' . $response->body() );
            }

            return $response->json();
        } );
    }

    /**
     * Build the callback URL.
     */
    protected function buildCallbackUrl(): string
    {
        $baseUrl = config( 'app.url' );
        $slug    = $this->configuration->slug;

        return "{$baseUrl}/auth/sso/{$slug}/callback";
    }

    /**
     * Exchange authorization code for tokens.
     *
     * @return array<string, mixed>
     */
    protected function exchangeCodeForTokens( string $code ): array
    {
        $discovery     = $this->getDiscoveryDocument();
        $tokenEndpoint = $discovery['token_endpoint'];

        $params = [
            'grant_type'    => 'authorization_code',
            'client_id'     => $this->settings['client_id'],
            'client_secret' => $this->settings['client_secret'],
            'redirect_uri'  => $this->buildCallbackUrl(),
            'code'          => $code,
        ];

        // Add PKCE verifier if used
        $codeVerifier = Session::pull( "sso.oidc.{$this->configuration->slug}.code_verifier" );
        if ( $codeVerifier ) {
            $params['code_verifier'] = $codeVerifier;
        }

        $response = Http::asForm()->post( $tokenEndpoint, $params );

        if ( ! $response->successful() ) {
            throw new RuntimeException( 'Failed to exchange code for tokens: ' . $response->body() );
        }

        return $response->json();
    }

    /**
     * Get user from tokens.
     *
     * Only a verified ID token says who signed in. The userinfo endpoint adds
     * details, and only when it answers about the same person.
     *
     * @param  array<string, mixed>  $tokens
     *
     * @throws RuntimeException If the ID token or the userinfo response can't be trusted.
     */
    protected function getUserFromTokens( array $tokens ): SsoUser
    {
        if ( ! is_string( $tokens['id_token'] ?? null ) || '' === $tokens['id_token'] ) {
            throw new RuntimeException( 'The identity provider sent no ID token' );
        }

        $claims           = $this->parseIdToken( $tokens['id_token'] );
        $userInfoEndpoint = $this->getDiscoveryDocument()['userinfo_endpoint'] ?? null;

        if ( ! $userInfoEndpoint || empty( $tokens['access_token'] ) ) {
            return $this->mapToSsoUser( $claims );
        }

        $response = Http::withToken( $tokens['access_token'] )->get( $userInfoEndpoint );
        $userInfo = $response->successful() ? $response->json() : null;

        if ( ! is_array( $userInfo ) ) {
            return $this->mapToSsoUser( $claims );
        }

        if ( ( $userInfo['sub'] ?? null ) !== $claims['sub'] ) {
            throw new RuntimeException( 'The userinfo response is about another user than the ID token' );
        }

        // "Verified" belongs to the address that it was sent with.
        if ( isset( $userInfo['email'] ) && ( $claims['email'] ?? null ) !== $userInfo['email'] ) {
            unset( $claims['email_verified'] );
        }

        return $this->mapToSsoUser( array_merge( $claims, $userInfo ) );
    }

    /**
     * Verify an ID token and return its claims.
     *
     * @throws RuntimeException If the token is not valid for this sign-in.
     *
     * @return array<string, mixed>
     */
    protected function parseIdToken( string $idToken ): array
    {
        // Used once, also when the token is refused.
        $expectedNonce = Session::pull( "sso.oidc.{$this->configuration->slug}.nonce" );

        $payload = $this->verifySignature( $idToken );

        // Validate issuer
        $expectedIssuer = rtrim( (string) ( $this->settings['issuer_url'] ?? '' ), '/' );
        $tokenIssuer    = is_string( $payload['iss'] ?? null ) ? rtrim( $payload['iss'], '/' ) : '';
        if ( '' === $expectedIssuer || $tokenIssuer !== $expectedIssuer ) {
            throw new RuntimeException( 'ID token issuer mismatch' );
        }

        // Validate audience (client_id)
        $clientId = $this->settings['client_id'] ?? null;
        $audience = (array) ( $payload['aud'] ?? [] );
        if ( empty( $clientId ) || ! in_array( $clientId, $audience, true ) ) {
            throw new RuntimeException( 'ID token audience mismatch' );
        }

        // A token for several audiences has to say who asked for it.
        if ( ( isset( $payload['azp'] ) || count( $audience ) > 1 ) && ( $payload['azp'] ?? null ) !== $clientId ) {
            throw new RuntimeException( 'ID token was issued to another client' );
        }

        // The signature check refuses an expired token, but not one without a date.
        if ( ! is_numeric( $payload['exp'] ?? null ) ) {
            throw new RuntimeException( 'ID token has no expiration date' );
        }

        if ( ! is_string( $expectedNonce ) || '' === $expectedNonce || ( $payload['nonce'] ?? null ) !== $expectedNonce ) {
            throw new RuntimeException( 'ID token nonce mismatch' );
        }

        if ( ! is_string( $payload['sub'] ?? null ) || '' === $payload['sub'] ) {
            throw new RuntimeException( 'ID token has no subject' );
        }

        return $payload;
    }

    /**
     * Check the signature and the dates of an ID token.
     *
     * @since 1.0.2
     *
     * @throws RuntimeException If the token isn't signed with a key of the identity provider.
     *
     * @return array<string, mixed>
     */
    protected function verifySignature( string $idToken ): array
    {
        $header    = json_decode( (string) base64_decode( strtr( explode( '.', $idToken )[0], '-_', '+/' ) ), true );
        $algorithm = is_array( $header ) ? ( $header['alg'] ?? null ) : null;
        $keyId     = is_array( $header ) ? ( $header['kid'] ?? null ) : null;

        if ( ! is_string( $algorithm ) || ! isset( static::ALGORITHMS[ $algorithm ] ) ) {
            throw new RuntimeException( 'ID token has an unsupported signature algorithm' );
        }

        $keyId = is_string( $keyId ) ? $keyId : null;
        $keys  = $this->findKeys( $algorithm, $keyId );

        // The identity provider may have changed its keys since they were stored.
        if ( [] === $keys ) {
            Cache::forget( $this->keysCacheKey() );

            $keys = $this->findKeys( $algorithm, $keyId );
        }

        $reason = 'no key of the identity provider fits';
        $leeway = JWT::$leeway;

        JWT::$leeway = static::CLOCK_SKEW;

        try {
            foreach ( $keys as $key ) {
                try {
                    return json_decode( (string) json_encode( JWT::decode( $idToken, $key ) ), true );
                } catch ( Throwable $e ) {
                    $reason = $e->getMessage();
                }
            }
        } finally {
            JWT::$leeway = $leeway;
        }

        throw new RuntimeException( "ID token could not be verified: {$reason}" );
    }

    /**
     * Find the keys of the identity provider that a token can be signed with.
     *
     * @since 1.0.2
     *
     * @return array<int, Key>
     */
    protected function findKeys( string $algorithm, ?string $keyId ): array
    {
        $keys = [];

        foreach ( $this->getKeySet() as $jwk ) {
            if ( ! is_array( $jwk )
                || ( $jwk['kty'] ?? null ) !== static::ALGORITHMS[ $algorithm ]
                || 'sig' !== ( $jwk['use'] ?? 'sig' )
                || ( $jwk['alg'] ?? $algorithm ) !== $algorithm
                || ( null !== $keyId && ( $jwk['kid'] ?? null ) !== $keyId )
            ) {
                continue;
            }

            try {
                $keys[] = JWK::parseKey( $jwk, $algorithm );
            } catch ( Throwable ) {
                continue;
            }
        }

        return array_values( array_filter( $keys ) );
    }

    /**
     * Fetch and cache the public keys of the identity provider.
     *
     * @since 1.0.2
     *
     * @throws RuntimeException If the keys can't be fetched.
     *
     * @return array<int, mixed>
     */
    protected function getKeySet(): array
    {
        return Cache::remember( $this->keysCacheKey(), $this->discoveryCacheDuration, function (): array {
            $keysUrl = $this->getDiscoveryDocument()['jwks_uri'] ?? null;

            if ( ! is_string( $keysUrl ) || '' === $keysUrl ) {
                throw new RuntimeException( 'The OIDC discovery document has no jwks_uri' );
            }

            $response = Http::get( $keysUrl );
            $keys     = $response->successful() ? $response->json( 'keys' ) : null;

            if ( ! is_array( $keys ) ) {
                throw new RuntimeException( 'Failed to fetch the keys of the identity provider' );
            }

            return array_values( $keys );
        } );
    }

    /**
     * The cache key for the public keys of the identity provider.
     *
     * @since 1.0.2
     */
    protected function keysCacheKey(): string
    {
        return 'security_sso_oidc_keys_' . $this->configuration->slug;
    }

    /**
     * Whether the email address may be used to find an existing user.
     *
     * @since 1.0.2
     *
     * @param  array<string, mixed>  $userInfo
     */
    protected function isEmailVerified( array $userInfo, string $emailClaim ): bool
    {
        if ( true === ( $this->settings['trust_email'] ?? false ) ) {
            return true;
        }

        return 'email' === $emailClaim && in_array( $userInfo['email_verified'] ?? null, [true, 'true'], true );
    }

    /**
     * Map user info to SsoUser.
     *
     * @param  array<string, mixed>  $userInfo
     */
    protected function mapToSsoUser( array $userInfo ): SsoUser
    {
        $mapping    = $this->configuration->attribute_mapping ?? [];
        $emailClaim = $mapping['email'] ?? 'email';

        return new SsoUser(
            id: $userInfo[ $mapping['id'] ?? 'sub' ] ?? $userInfo['sub'] ?? '',
            idpId: $this->configuration->slug,
            nameId: $userInfo['sub'] ?? null,
            email: $userInfo[ $emailClaim ] ?? null,
            name: $userInfo[ $mapping['name'] ?? 'name' ] ?? null,
            firstName: $userInfo[ $mapping['first_name'] ?? 'given_name' ] ?? null,
            lastName: $userInfo[ $mapping['last_name'] ?? 'family_name' ] ?? null,
            sessionIndex: null, // OIDC doesn't have session index like SAML
            attributes: $userInfo,
            emailVerified: $this->isEmailVerified( $userInfo, $emailClaim ),
        );
    }
}
