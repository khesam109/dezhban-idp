package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientPolicy;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import java.util.Map;

final class NativeGrantAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {
    static final AuthorizationGrantType TYPE = new AuthorizationGrantType(ClientPolicy.NATIVE_GRANT);

    NativeGrantAuthenticationToken(NativeClientAuthenticationProvider.Installed client) {
        super(TYPE, client, Map.of());
    }
}
