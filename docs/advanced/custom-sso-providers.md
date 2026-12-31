---
title: Custom SSO Providers
---

# Custom SSO Providers

`SsoManager` itself is concrete — what's pluggable is the per-type implementation. The shipped `SamlServiceProvider`, `OidcClient`, and `LdapAuthenticator` are configuration-driven wrappers around external libraries. To swap in your own library or a custom protocol, register a new type.

## Adding a type

```php
use ArtisanPackUI\SecurityAdvancedAuth\Authentication\Sso\SsoManager;

$this->app->afterResolving( SsoManager::class, function ( SsoManager $manager ): void {
    $manager->extend( 'kerberos', \App\Auth\Sso\KerberosProvider::class );
} );
```

The provider class must implement `SsoProviderInterface`:

```php
interface SsoProviderInterface
{
    public function getName(): string;
    public function getLoginUrl( SsoConfiguration $config, array $options = [] ): string;
    public function handleCallback( SsoConfiguration $config, Request $request ): SsoUser;
    public function getLogoutUrl( SsoConfiguration $config, array $options = [] ): ?string;
    public function handleLogout( SsoConfiguration $config, Request $request ): bool;
    public function getMetadata( SsoConfiguration $config ): ?string;
}
```

## Configurable IdP

Each IdP is an `SsoConfiguration` row with `type`, `slug`, and a free-form `settings` JSON. Your provider class reads the `settings` to know IdP-specific details (endpoints, certificates, secrets).

```php
SsoConfiguration::create([
    'slug'   => 'corp-kerberos',
    'name'   => 'Corporate Kerberos',
    'type'   => 'kerberos',
    'settings' => [
        'realm'   => 'CORP.EXAMPLE.COM',
        'kdc'     => 'krb.corp.example.com',
        // ... whatever your provider needs
    ],
    'is_enabled' => true,
]);
```

Login URL: `/auth/sso/corp-kerberos/login` automatically routes through your `KerberosProvider`.

## Bring-your-own SAML library

The shipped `SamlServiceProvider` verifies responses with `onelogin/php-saml`; see [Verifying SAML responses](../usage/sso.md#verifying-saml-responses). To use another library, implement `SsoProviderInterface` and register your class as the `saml` type:

```php
$manager->extend( 'saml', \App\Auth\Sso\MySamlProvider::class );
```

Your provider then decides who is signed in. Refuse every response without a valid signature from the certificate that you stored, and check the audience, the dates and that the response wasn't used before.

## Multiple IdPs of the same type

The `slug` identifies the IdP, not the type. You can have 5 OIDC IdPs (`okta`, `auth0`, `azure-ad`, `keycloak`, `custom-oidc`) all using the same `OidcClient` provider — each with its own `SsoConfiguration` row carrying different config.

The `slug` becomes the URL path: `/auth/sso/okta/login` vs `/auth/sso/auth0/login`.

## Bypassing the bundled controllers

If your SSO flow doesn't fit the standard redirect-callback pattern, disable the routes and wire your own controllers that call the manager directly:

```php
$loginUrl = app(SsoManager::class)->login('corp-okta');
return redirect()->away($loginUrl);
```
