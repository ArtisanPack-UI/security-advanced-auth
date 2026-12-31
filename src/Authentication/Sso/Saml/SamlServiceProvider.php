<?php

/**
 * SamlServiceProvider SAML SSO class.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAdvancedAuth
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\Saml;

use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Contracts\SsoProviderInterface;
use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\SsoUser;
use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoConfiguration;
use DOMDocument;
use DOMXPath;
use Exception;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\Settings;
use OneLogin\Saml2\Utils;
use RuntimeException;
use Throwable;

/**
 * SAML 2.0 Service Provider implementation.
 *
 * Responses are verified by `onelogin/php-saml`, which has to be installed in
 * the application. Without it, or without the certificate of the identity
 * provider, every response is refused.
 */
class SamlServiceProvider implements SsoProviderInterface
{
    /**
     * The SSO configuration.
     */
    protected ?SsoConfiguration $configuration = null;

    /**
     * The parsed IdP settings.
     *
     * @var array<string, mixed>
     */
    protected array $idpSettings = [];

    /**
     * The SP settings.
     *
     * @var array<string, mixed>
     */
    protected array $spSettings = [];

    /**
     * Get the provider type.
     */
    public function getType(): string
    {
        return 'saml';
    }

    /**
     * Configure the provider.
     */
    public function configure( SsoConfiguration $configuration ): self
    {
        $this->configuration = $configuration;
        $this->parseConfiguration();

        return $this;
    }

    /**
     * Get the login URL.
     */
    public function getLoginUrl( array $options = [] ): string
    {
        $samlRequest = $this->buildAuthnRequest();

        $params = [
            'SAMLRequest' => base64_encode( gzdeflate( $samlRequest ) ),
        ];

        // Add RelayState if provided
        if ( ! empty( $options['relay_state'] ) ) {
            $params['RelayState'] = $options['relay_state'];
        }

        return $this->idpSettings['ssoUrl'] . '?' . http_build_query( $params );
    }

    /**
     * Handle the SAML callback (ACS).
     *
     * Only the body of a POST request is read, which is how identity providers
     * send a response.
     */
    public function handleCallback( Request $request ): SsoUser
    {
        $samlResponse = $request->isMethod( 'POST' ) ? $request->request->get( 'SAMLResponse' ) : null;

        if ( ! is_string( $samlResponse ) || '' === $samlResponse ) {
            throw new RuntimeException( 'No SAML response received' );
        }

        return $this->extractUserFromResponse( $this->verifyResponse( $samlResponse, $request ) );
    }

    /**
     * Get the logout URL.
     */
    public function getLogoutUrl( array $options = [] ): ?string
    {
        if ( empty( $this->idpSettings['sloUrl'] ) ) {
            return null;
        }

        $logoutRequest = $this->buildLogoutRequest( $options );

        $params = [
            'SAMLRequest' => base64_encode( gzdeflate( $logoutRequest ) ),
        ];

        if ( ! empty( $options['relay_state'] ) ) {
            $params['RelayState'] = $options['relay_state'];
        }

        return $this->idpSettings['sloUrl'] . '?' . http_build_query( $params );
    }

    /**
     * Handle the logout response.
     */
    public function handleLogout( Request $request ): bool
    {
        $samlResponse = $request->input( 'SAMLResponse' );

        if ( empty( $samlResponse ) ) {
            return false;
        }

        try {
            // Parse and validate logout response with XXE protection
            $xml = base64_decode( $samlResponse );
            $dom = $this->loadXmlSecurely( $xml );

            $xpath = new DOMXPath( $dom );
            $xpath->registerNamespace( 'samlp', 'urn:oasis:names:tc:SAML:2.0:protocol' );

            $statusCode = $xpath->query( '//samlp:StatusCode/@Value' )->item( 0 )?->nodeValue;

            return 'urn:oasis:names:tc:SAML:2.0:status:Success' === $statusCode;
        } catch ( Exception ) {
            return false;
        }
    }

    /**
     * Get the SP metadata.
     */
    public function getMetadata(): ?string
    {
        $entityId     = $this->spSettings['entityId'];
        $acsUrl       = $this->spSettings['assertionConsumerServiceUrl'];
        $sloUrl       = $this->spSettings['singleLogoutServiceUrl'];
        $nameIdFormat = $this->spSettings['nameIdFormat'];

        $metadata = <<<XML
<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     entityID="{$entityId}">
    <md:SPSSODescriptor
        AuthnRequestsSigned="true"
        WantAssertionsSigned="true"
        protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <md:NameIDFormat>{$nameIdFormat}</md:NameIDFormat>
        <md:AssertionConsumerService
            Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
            Location="{$acsUrl}"
            index="0"/>
        <md:SingleLogoutService
            Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
            Location="{$sloUrl}"/>
    </md:SPSSODescriptor>
</md:EntityDescriptor>
XML;

        return $metadata;
    }

    /**
     * Validate the configuration.
     */
    public function validateConfiguration(): array
    {
        $errors = [];

        if ( empty( $this->idpSettings['entityId'] ) ) {
            $errors['idp_entity_id'] = 'IdP Entity ID is required';
        }

        if ( empty( $this->idpSettings['ssoUrl'] ) ) {
            $errors['idp_sso_url'] = 'IdP SSO URL is required';
        }

        if ( empty( $this->idpSettings['x509certs'] ) ) {
            $errors['idp_certificate'] = 'IdP Certificate is required';
        }

        if ( ! class_exists( Response::class ) ) {
            $errors['library'] = 'onelogin/php-saml is required to verify SAML responses';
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
                $value               = $providerAttributes[ $providerKey ];
                $mapped[ $localKey ] = is_array( $value ) ? $value[0] : $value;
            }
        }

        return $mapped;
    }

    /**
     * Check if single logout is supported.
     */
    public function supportsSingleLogout(): bool
    {
        return ! empty( $this->idpSettings['sloUrl'] );
    }

    /**
     * Check if JIT provisioning is supported.
     */
    public function supportsJitProvisioning(): bool
    {
        return config( 'artisanpack.security-advanced-auth.sso.jit_provisioning', true );
    }

    /**
     * Parse the configuration into settings.
     */
    protected function parseConfiguration(): void
    {
        $settings = $this->configuration->settings ?? [];

        // IdP settings
        $certificates      = $settings['idp_certificate'] ?? $this->configuration->certificate ?? '';
        $this->idpSettings = [
            'entityId' => $settings['idp_entity_id'] ?? '',
            'ssoUrl'   => $settings['idp_sso_url'] ?? '',
            'sloUrl'   => $settings['idp_slo_url'] ?? null,
            // More than one certificate can be given as an array, for the time in
            // which the identity provider changes to a new one.
            'x509certs' => array_values( array_filter( (array) $certificates ) ),
        ];

        // SP settings from global config
        $samlConfig       = config( 'artisanpack.security-advanced-auth.sso.saml', [] );
        $this->spSettings = [
            'entityId'                    => $samlConfig['entity_id'] ?? config( 'app.url' ),
            'assertionConsumerServiceUrl' => $this->buildAcsUrl(),
            'singleLogoutServiceUrl'      => $this->buildSloUrl(),
            'x509cert'                    => $samlConfig['certificate'] ?? '',
            'privateKey'                  => $samlConfig['private_key'] ?? '',
            'signRequests'                => $samlConfig['sign_requests'] ?? true,
            'signAssertions'              => $samlConfig['sign_assertions'] ?? true,
            'nameIdFormat'                => $samlConfig['name_id_format'] ?? 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
        ];
    }

    /**
     * Build the ACS URL.
     */
    protected function buildAcsUrl(): string
    {
        $baseUrl = config( 'app.url' );
        $slug    = $this->configuration->slug ?? 'saml';

        return "{$baseUrl}/auth/sso/{$slug}/acs";
    }

    /**
     * Build the SLO URL.
     */
    protected function buildSloUrl(): string
    {
        $baseUrl = config( 'app.url' );
        $slug    = $this->configuration->slug ?? 'saml';

        return "{$baseUrl}/auth/sso/{$slug}/logout";
    }

    /**
     * Build the SAML AuthnRequest.
     */
    protected function buildAuthnRequest(): string
    {
        $id           = '_' . Str::uuid()->toString();
        $issueInstant = gmdate( 'Y-m-d\TH:i:s\Z' );

        Cache::put( $this->cacheKey( 'request', $id ), true, now()->addHour() );

        $authnRequest = <<<XML
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{$id}"
    Version="2.0"
    IssueInstant="{$issueInstant}"
    Destination="{$this->idpSettings['ssoUrl']}"
    AssertionConsumerServiceURL="{$this->spSettings['assertionConsumerServiceUrl']}"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
    <saml:Issuer>{$this->spSettings['entityId']}</saml:Issuer>
    <samlp:NameIDPolicy
        Format="{$this->spSettings['nameIdFormat']}"
        AllowCreate="true"/>
</samlp:AuthnRequest>
XML;

        return $authnRequest;
    }

    /**
     * Safely load XML with XXE protection.
     *
     * @throws RuntimeException if XML parsing fails
     */
    protected function loadXmlSecurely( string $xml ): DOMDocument
    {
        $previousInternalErrors = libxml_use_internal_errors( true );

        try {
            $dom                     = new DOMDocument;
            $dom->preserveWhiteSpace = false;

            // LIBXML_NONET prevents network access during parsing
            // Remove LIBXML_NOENT as it enables entity substitution
            $options = LIBXML_NONET;

            if ( ! $dom->loadXML( $xml, $options ) ) {
                $errors = libxml_get_errors();
                libxml_clear_errors();
                $errorMsg = ! empty( $errors ) ? $errors[0]->message : 'Unknown XML parsing error';
                throw new RuntimeException( 'Failed to parse XML: ' . trim( $errorMsg ) );
            }

            return $dom;
        } finally {
            libxml_use_internal_errors( $previousInternalErrors );
        }
    }

    /**
     * Verify a SAML response and read the person from its signed part.
     *
     * @return array{name_id: string, session_index: ?string, attributes: array<string, mixed>}
     */
    protected function verifyResponse( string $samlResponse, Request $request ): array
    {
        if ( ! class_exists( Response::class ) ) {
            throw new RuntimeException( 'SAML responses cannot be verified. Install onelogin/php-saml to use SAML sign-in.' );
        }

        if ( empty( $this->idpSettings['x509certs'] ) ) {
            throw new RuntimeException( 'SAML responses cannot be verified. The certificate of the identity provider is missing.' );
        }

        $hadRequestUri = array_key_exists( 'REQUEST_URI', $_SERVER );
        $requestUri    = $_SERVER['REQUEST_URI'] ?? null;

        try {
            // The library reads the address of this request from globals, which
            // are not reliable behind a proxy or under a long-running server.
            $_SERVER['REQUEST_URI'] = $request->getBaseUrl() . $request->getPathInfo();
            Utils::setBaseURL( $request->getSchemeAndHttpHost() );

            $response = new Response( new Settings( $this->buildLibrarySettings() ), $samlResponse );

            if ( ! $response->isValid() ) {
                throw new RuntimeException( (string) $response->getError( false ) );
            }

            if ( ! in_array( $this->spSettings['entityId'], $response->getAudiences(), true ) ) {
                throw new RuntimeException( 'The response names no audience' );
            }

            $this->ensureRequestIsKnown( $response );
            $this->ensureResponseIsNew( $response );

            return [
                'name_id'       => $response->getNameId(),
                'session_index' => $response->getSessionIndex(),
                'attributes'    => array_map(
                    fn ( array $values ) => 1 === count( $values ) ? $values[0] : $values,
                    $response->getAttributes(),
                ),
            ];
        } catch ( Throwable $e ) {
            throw new RuntimeException( 'SAML response refused: ' . $e->getMessage(), 0, $e );
        } finally {
            Utils::setBaseURL( '' );

            if ( $hadRequestUri ) {
                $_SERVER['REQUEST_URI'] = $requestUri;
            } else {
                unset( $_SERVER['REQUEST_URI'] );
            }
        }
    }

    /**
     * Build the settings for the SAML library.
     *
     * @return array<string, mixed>
     */
    protected function buildLibrarySettings(): array
    {
        return [
            'strict' => true,
            'debug'  => false,
            'sp'     => [
                'entityId'                 => $this->spSettings['entityId'],
                'assertionConsumerService' => ['url' => $this->spSettings['assertionConsumerServiceUrl']],
                'NameIDFormat'             => $this->spSettings['nameIdFormat'],
                'x509cert'                 => $this->spSettings['x509cert'],
                'privateKey'               => $this->spSettings['privateKey'],
            ],
            'idp' => [
                'entityId'            => $this->idpSettings['entityId'],
                'singleSignOnService' => ['url' => $this->idpSettings['ssoUrl']],
                'x509certMulti'       => ['signing' => $this->idpSettings['x509certs']],
            ],
        ];
    }

    /**
     * Refuse an answer to a request that this application did not send.
     *
     * A sign-in that starts at the identity provider names no request and is
     * let through.
     */
    protected function ensureRequestIsKnown( Response $response ): void
    {
        $document   = $response->getXMLDocument();
        $xpath      = new DOMXPath( $document );
        $requestIds = [$document->documentElement->getAttribute( 'InResponseTo' )];

        $xpath->registerNamespace( 'saml', 'urn:oasis:names:tc:SAML:2.0:assertion' );

        foreach ( $xpath->query( '//saml:SubjectConfirmationData/@InResponseTo' ) as $attribute ) {
            $requestIds[] = $attribute->nodeValue;
        }

        foreach ( array_unique( array_filter( $requestIds ) ) as $requestId ) {
            if ( ! Cache::pull( $this->cacheKey( 'request', $requestId ) ) ) {
                throw new RuntimeException( 'The response answers a request that is unknown, too old or already answered' );
            }
        }
    }

    /**
     * Refuse an assertion that was used before.
     */
    protected function ensureResponseIsNew( Response $response ): void
    {
        $assertionId = $response->getAssertionId();
        $validUntil  = $response->getAssertionNotOnOrAfter();

        if ( empty( $assertionId ) || empty( $validUntil ) ) {
            throw new RuntimeException( 'The assertion has no ID or no end date' );
        }

        $seconds = max( 1, (int) $validUntil - time() ) + Constants::ALLOWED_CLOCK_DRIFT + 60;

        if ( ! Cache::add( $this->cacheKey( 'assertion', $assertionId ), true, $seconds ) ) {
            throw new RuntimeException( 'The assertion was used before' );
        }
    }

    /**
     * Build the cache key for the ID of a request or an assertion.
     */
    protected function cacheKey( string $kind, string $id ): string
    {
        return "security_sso_saml_{$kind}_" . hash( 'sha256', $this->configuration->slug . '|' . $id );
    }

    /**
     * Extract user from SAML response.
     *
     * @param  array<string, mixed>  $response
     */
    protected function extractUserFromResponse( array $response ): SsoUser
    {
        $attributes = $response['attributes'];
        $mapping    = $this->configuration->attribute_mapping ?? [];

        // Apply attribute mapping
        $email     = $this->getMappedAttribute( $attributes, $mapping, 'email' );
        $name      = $this->getMappedAttribute( $attributes, $mapping, 'name' );
        $firstName = $this->getMappedAttribute( $attributes, $mapping, 'first_name' );
        $lastName  = $this->getMappedAttribute( $attributes, $mapping, 'last_name' );

        // Generate user ID from NameID or email
        $userId = $response['name_id'] ?? $email ?? Str::uuid()->toString();

        return new SsoUser(
            id: $userId,
            idpId: $this->configuration->slug,
            nameId: $response['name_id'],
            email: $email,
            name: $name ?: trim( ( $firstName ?? '' ) . ' ' . ( $lastName ?? '' ) ) ?: null,
            firstName: $firstName,
            lastName: $lastName,
            sessionIndex: $response['session_index'],
            attributes: $attributes,
        );
    }

    /**
     * Get a mapped attribute value.
     *
     * @param  array<string, mixed>  $attributes
     * @param  array<string, string>  $mapping
     */
    protected function getMappedAttribute( array $attributes, array $mapping, string $key ): ?string
    {
        $attributeName = $mapping[ $key ] ?? null;

        if ( null === $attributeName ) {
            // Try common attribute names
            $commonNames = $this->getCommonAttributeNames( $key );
            foreach ( $commonNames as $name ) {
                if ( isset( $attributes[ $name ] ) ) {
                    return is_array( $attributes[ $name ] ) ? $attributes[ $name ][0] : $attributes[ $name ];
                }
            }

            return null;
        }

        $value = $attributes[ $attributeName ] ?? null;

        return is_array( $value ) ? $value[0] : $value;
    }

    /**
     * Get common attribute names for a key.
     *
     * @return array<string>
     */
    protected function getCommonAttributeNames( string $key ): array
    {
        return match ( $key ) {
            'email' => [
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                'email',
                'mail',
                'Email',
            ],
            'name' => [
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                'name',
                'displayName',
                'cn',
            ],
            'first_name' => [
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
                'givenName',
                'firstName',
                'first_name',
            ],
            'last_name' => [
                'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
                'surname',
                'lastName',
                'last_name',
                'sn',
            ],
            default => [],
        };
    }

    /**
     * Build the SAML LogoutRequest.
     *
     * @param  array<string, mixed>  $options
     */
    protected function buildLogoutRequest( array $options ): string
    {
        $id           = '_' . Str::uuid()->toString();
        $issueInstant = gmdate( 'Y-m-d\TH:i:s\Z' );
        $nameId       = $options['name_id'] ?? '';
        $sessionIndex = $options['session_index'] ?? '';

        $logoutRequest = <<<XML
<samlp:LogoutRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{$id}"
    Version="2.0"
    IssueInstant="{$issueInstant}"
    Destination="{$this->idpSettings['sloUrl']}">
    <saml:Issuer>{$this->spSettings['entityId']}</saml:Issuer>
    <saml:NameID>{$nameId}</saml:NameID>
    <samlp:SessionIndex>{$sessionIndex}</samlp:SessionIndex>
</samlp:LogoutRequest>
XML;

        return $logoutRequest;
    }
}
