<?php

declare( strict_types=1 );

namespace Tests\Support;

use Illuminate\Support\Str;
use OneLogin\Saml2\Utils;

/**
 * A small identity provider that signs SAML responses for tests.
 *
 * @since 1.0.2
 */
class SamlIdentityProvider
{
    public string $certificate = '';

    public string $privateKey = '';

    public function __construct()
    {
        $key     = openssl_pkey_new( ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA] );
        $request = openssl_csr_new( ['commonName' => 'idp.test'], $key, ['digest_alg' => 'sha256'] );

        openssl_x509_export( openssl_csr_sign( $request, null, $key, 30, ['digest_alg' => 'sha256'] ), $this->certificate );
        openssl_pkey_export( $key, $this->privateKey );
    }

    /**
     * Build the XML of a response.
     *
     * @param  array<string, mixed>  $with  Values that differ from a good response. Null leaves a part out.
     */
    public function response( string $email, array $with = [] ): string
    {
        $with += [
            'audience'  => 'http://localhost',
            'recipient' => 'http://localhost/auth/sso/corp/callback',
            'issuer'    => 'https://idp.test',
            'until'     => time() + 300,
            'answers'   => null,
            'id'        => '_' . Str::uuid(),
        ];

        $time     = fn ( int $timestamp ): string => gmdate( 'Y-m-d\TH:i:s\Z', $timestamp );
        $now      = $time( time() );
        $from     = $time( $with['until'] - 600 );
        $until    = $time( $with['until'] );
        $answers  = null === $with['answers'] ? '' : ' InResponseTo="' . $with['answers'] . '"';
        $audience = null === $with['audience'] ? '' : "<saml:AudienceRestriction><saml:Audience>{$with['audience']}</saml:Audience></saml:AudienceRestriction>";
        $response = '_' . Str::uuid();

        return <<<XML
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{$response}" Version="2.0" IssueInstant="{$now}" Destination="{$with['recipient']}"{$answers}><saml:Issuer>{$with['issuer']}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{$with['id']}" Version="2.0" IssueInstant="{$now}"><saml:Issuer>{$with['issuer']}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{$email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{$until}" Recipient="{$with['recipient']}"{$answers}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{$from}" NotOnOrAfter="{$until}">{$audience}</saml:Conditions><saml:AuthnStatement AuthnInstant="{$now}" SessionIndex="_session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue>{$email}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
XML;
    }

    /**
     * Sign the XML of a response and encode it as a browser would send it.
     */
    public function sign( string $xml ): string
    {
        return base64_encode( Utils::addSign( $xml, $this->privateKey, $this->certificate ) );
    }

    /**
     * Build, sign and encode a response.
     *
     * @param  array<string, mixed>  $with  Values that differ from a good response.
     */
    public function signedResponse( string $email, array $with = [] ): string
    {
        return $this->sign( $this->response( $email, $with ) );
    }
}
