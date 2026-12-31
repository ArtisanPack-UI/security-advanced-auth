<?php

declare( strict_types=1 );

namespace Tests\Support;

use ArtisanPackUI\SecurityAdvancedAuth\Models\SsoIdentity;
use Illuminate\Foundation\Auth\User;

/**
 * A user model with the method that signing in through SSO needs.
 *
 * @since 1.0.2
 */
class SsoUser extends User
{
    protected $table = 'users';

    protected $guarded = [];

    /**
     * Link an SSO identity to the user.
     *
     * @param  array<string, mixed>  $attributes  The attributes from the identity provider.
     */
    public function linkSsoIdentity( string $idpId, string $idpUserId, ?string $nameId, array $attributes, ?string $sessionIndex ): SsoIdentity
    {
        return SsoIdentity::create( [
            'user_id'       => $this->getKey(),
            'idp_id'        => $idpId,
            'idp_user_id'   => $idpUserId,
            'name_id'       => $nameId,
            'attributes'    => $attributes,
            'session_index' => $sessionIndex,
        ] );
    }
}
