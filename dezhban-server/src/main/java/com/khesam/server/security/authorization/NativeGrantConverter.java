package com.khesam.server.security.authorization;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.web.authentication.AuthenticationConverter;

public final class NativeGrantConverter implements AuthenticationConverter {
    @Override public Authentication convert(HttpServletRequest request) {
        if (!NativeGrantAuthenticationToken.TYPE.getValue().equals(request.getParameter("grant_type"))) return null;
        var principal = SecurityContextHolder.getContext().getAuthentication();
        if (!(principal instanceof NativeClientAuthenticationProvider.Installed installed) || !installed.isAuthenticated()) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
        }
        // The client stage captured the exact immutable request. Do not rebind the grant from HTTP.
        return new NativeGrantAuthenticationToken(installed);
    }
}
