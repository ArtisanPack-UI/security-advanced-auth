---
title: SSO
---

# SSO (SAML / OIDC / LDAP)

`SsoManager` (302 lines) orchestrates SAML 2.0, OIDC, and LDAP IdPs. Each IdP is defined as an `SsoConfiguration` row — DB-driven so admins can add new IdPs at runtime.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/auth/sso/{slug}/login` | Begin login — redirect to IdP |
| GET / POST | `/auth/sso/{slug}/callback` | Receive IdP response (SAML ACS = POST, OIDC code = GET) |
| POST | `/auth/sso/{slug}/acs` | The same as callback, for SAML. This is the address in the metadata |
| POST | `/auth/sso/{slug}/logout` | Begin SLO (Single Logout) |
| GET | `/auth/sso/{slug}/logout/callback` | Receive IdP's SLO callback |
| GET | `/auth/sso/{slug}/metadata` | SAML SP metadata (XML) |

## Defining an IdP

```php
use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoConfiguration;

// OIDC
SsoConfiguration::create([
    'slug'       => 'corp-okta',
    'name'       => 'Corporate Okta',
    'type'       => 'oidc',
    'settings'   => [
        'issuer_url'    => 'https://corp.okta.com',
        'client_id'     => env('OKTA_CLIENT_ID'),
        'client_secret' => env('OKTA_CLIENT_SECRET'),
        'scopes'        => ['openid', 'email', 'profile'],
    ],
    'is_enabled' => true,
    'is_default' => false,
]);

// SAML
SsoConfiguration::create([
    'slug'   => 'corp-saml',
    'name'   => 'Corporate SAML',
    'type'   => 'saml',
    'settings' => [
        'idp_entity_id'   => 'https://saml.corp.example.com',
        'idp_sso_url'     => 'https://saml.corp.example.com/sso',
        'idp_certificate' => '-----BEGIN CERTIFICATE-----...',
    ],
    'is_enabled' => true,
]);

// LDAP
SsoConfiguration::create([
    'slug'   => 'corp-ldap',
    'name'   => 'Corporate LDAP',
    'type'   => 'ldap',
    'settings' => [
        'hosts'   => ['ldap.corp.example.com'],
        'port'    => 636,
        'use_ssl' => true,
        'use_tls' => false,
        'base_dn' => 'dc=corp,dc=example,dc=com',
    ],
    'is_enabled' => true,
]);
```

## Triggering login

```blade
<a href="{{ route('security-advanced-auth.sso.login', ['slug' => 'corp-okta']) }}">
    Sign in with Corporate Okta
</a>
```

The user goes to the IdP, authenticates there, IdP redirects back to `/auth/sso/corp-okta/callback`. The bundled `SsoController` handles user creation / linking and logs the user in.

## Identity linking

When a user signs in via SSO, the `SsoManager::findOrCreateUser()` method:

1. Looks up an `SsoIdentity` matching the IdP's user identifier
2. If found, returns the linked User
3. If not found, looks for a User with the same email address and links it. With OpenID Connect, only when the address is verified
4. If there is none, creates a new User from the IdP attributes and writes the link

For "link existing account" flows where the user is already signed in, call `linkIdentity( $user, $ssoUser )` directly.

## SAML SP metadata

Your SAML IdP needs your SP metadata to federate. Expose it via the bundled metadata endpoint — `https://your-app.com/auth/sso/{slug}/metadata` returns the XML. Most IdPs (Okta, OneLogin, Azure AD, etc.) accept a URL for SP setup; point them here.

## Single Logout (SLO)

The shipped flow:

1. User clicks "Sign out" in your app.
2. Your logout flow calls `/auth/sso/{slug}/logout`.
3. `SsoController` logs the user out locally and redirects to the IdP's logout URL.
4. After IdP signs the user out, IdP redirects back to `/auth/sso/{slug}/logout/callback`.
5. `SsoController::logoutCallback()` runs your post-logout logic.

Not all SAML IdPs support SLO. For those that don't, calling local logout is sufficient.

## Verifying SAML responses

SAML responses are verified with `onelogin/php-saml`. Install it in your application:

```bash
composer require onelogin/php-saml:^4.7
```

Without it, or without `idp_certificate`, every response is refused. A response is accepted only when:

- it, or its assertion, is signed with the stored certificate
- its issuer is `idp_entity_id`
- its audience is `artisanpack.security-advanced-auth.sso.saml.entity_id`, by default `APP_URL`
- it was sent to the address that received it, and is within its dates
- it answers a request from the last hour, or names no request (sign-in that starts at the identity provider)
- its assertion wasn't used before

Requests and used assertions are remembered in the cache, so servers behind a load balancer need a shared one. While the identity provider changes its certificate, `idp_certificate` can be an array with both.

## Verifying OpenID Connect sign-ins

The ID token is verified with the keys that the provider publishes at its `jwks_uri`. A sign-in is accepted only when:

- the token is signed with one of those keys (`RS256`, `RS384`, `RS512`, `ES256`, `ES384` or `EdDSA`)
- its issuer is `issuer_url`, and it was made for `client_id`
- it is within its dates, with five minutes for clocks that differ
- it has the nonce of this sign-in
- the userinfo response, if there is one, has the same `sub`

Tokens signed with the client secret (`HS256`) are refused.

Someone who signs in for the first time gets an existing account only when the provider says that the email address is verified (`email_verified`). Some providers never say so. If yours doesn't, and people can't choose their own address there, trust its addresses:

```php
'settings' => [
    // ...
    'trust_email' => true,
],
```

Without it, those people are refused. Anyone who was linked before signs in as usual.

## Other libraries

To use another library, register your own provider. See [Custom SSO providers](../advanced/custom-sso-providers.md).
