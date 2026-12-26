package com.khesam.server.security.authorization;

import com.khesam.authentication.domain.DeviceDenied;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;

public final class NativeClientAuthenticationProvider implements AuthenticationProvider {
    static final class Installed extends OAuth2ClientAuthenticationToken {
        final NativeFlowService.VerifiedClient verified;
        Installed(NativeFlowService.VerifiedClient verified) {
            super(verified.client(), ClientAuthenticationMethod.NONE, null);
            this.verified = verified;
        }
    }

    private final NativeFlowService flows;

    public NativeClientAuthenticationProvider(NativeFlowService flows) { this.flows = flows; }

    @Override public boolean supports(Class<?> type) { return type == NativeClientAuthenticationConverter.Pending.class; }

    @Override public Authentication authenticate(Authentication authentication) {
        var pending = (NativeClientAuthenticationConverter.Pending) authentication;
        var form = pending.form;
        try {
            return new Installed(flows.installation(form.id(), form.request(), pending.source, form.response()));
        } catch (IllegalArgumentException | DeviceDenied denied) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
        }
    }
}
