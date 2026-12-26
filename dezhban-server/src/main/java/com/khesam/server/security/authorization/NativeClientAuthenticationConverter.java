package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientPolicy;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationConverter;

import java.util.List;

public final class NativeClientAuthenticationConverter implements AuthenticationConverter {
    // A distinct request type prevents SAS's public-client PKCE provider from handling this proof.
    static final class Pending extends AbstractAuthenticationToken {
        final NativeForm form;
        final byte[] source;
        Pending(NativeForm form, byte[] source) {
            super(List.of());
            this.form = form;
            this.source = source;
        }
        @Override public Object getCredentials() { return null; }
        @Override public Object getPrincipal() { return form.request().client(); }
    }

    @Override public Authentication convert(HttpServletRequest request) {
        if (!ClientPolicy.NATIVE_GRANT.equals(request.getParameter("grant_type"))) return null;
        return new Pending(NativeForm.read(request,"token"), (byte[]) request.getAttribute(NativeForm.SOURCE));
    }
}
