package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.grants.api.TokenLifecycle;
import com.khesam.grants.api.RefreshStore;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.authentication.*;

import java.util.UUID;

public final class ClientRevocationProvider implements AuthenticationProvider {
    private final AccessTokenVerifier verifier;
    private final TokenLifecycle tokens;
    private final RefreshStore refresh;
    private final LifecycleAdmissionFilter admission;

    public ClientRevocationProvider(AccessTokenVerifier verifier, TokenLifecycle tokens, RefreshStore refresh,
                                    LifecycleAdmissionFilter admission) {
        this.refresh = refresh;
        this.verifier = verifier;
        this.tokens = tokens;
        this.admission = admission;
    }

    @Override public boolean supports(Class<?> type) { return type == OAuth2TokenRevocationAuthenticationToken.class; }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2TokenRevocationAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken caller) || !caller.isAuthenticated()
                || !ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(caller.getClientAuthenticationMethod()))
            throw denied();
        var client = caller.getRegisteredClient();
        if (client == null || !ClientCategory.SOKAN.name().equals(
                client.getClientSettings().getSetting(DezhbanRegisteredClients.CATEGORY))) throw denied();
        admission.admitCaller(client.getClientId());
        var id = UUID.fromString(client.getId());
        Long revision = client.getClientSettings().getSetting(DezhbanRegisteredClients.REVISION);
        if (revision == null) throw denied();
        // Opaque refresh values and compact JWTs have disjoint syntax. A caller's hint
        // cannot change the target. Unknown or other-owner digests also receive empty success.
        if (request.getToken().matches("[A-Za-z0-9_-]{43}")) {
            refresh.revoke(new RefreshStore.Owner(id, revision), request.getToken());
            return request;
        }
        // Withdrawal must remain possible after a permission change. Check ownership independently of activity.
        var row = verifier.find(request.getToken(), null).orElse(null);
        if (row == null) return request; // RFC 7009 gives unknown and already-revoked tokens the same empty success.
        if (!id.equals(row.registration()) || !client.getClientId().equals(row.client())) throw denied();
        tokens.revoke(row, id, revision);
        var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, request.getToken(),
                row.token().issued(), row.token().expires(), row.scopes());
        return new OAuth2TokenRevocationAuthenticationToken(token, caller);
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }
}
