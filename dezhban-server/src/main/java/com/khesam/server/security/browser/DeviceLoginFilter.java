package com.khesam.server.security.browser;

import com.khesam.authentication.api.WebAuthn;
import com.khesam.authentication.security.webauthn.DeviceAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

public final class DeviceLoginFilter extends AbstractAuthenticationProcessingFilter {
    public DeviceLoginFilter(AuthenticationManager manager) {
        super(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/webauthn/login"), manager);
    }

    @Override public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response) {
        var token = new DeviceAuthentication(assertion(request), LoginFlowStore.binding(request));
        token.setDetails(authenticationDetailsSource.buildDetails(request));
        return getAuthenticationManager().authenticate(token);
    }

    public static WebAuthn.Assertion assertion(HttpServletRequest request) {
        return new WebAuthn.Assertion(field(request, "id"), field(request, "rawId"), field(request, "clientData"),
                field(request, "authData"), field(request, "signature"), field(request, "userHandle"),
                field(request, "attachment"));
    }

    public static String field(HttpServletRequest request, String name) {
        var values = request.getParameterValues(name);
        if (values == null || values.length != 1) throw new WebAuthn.Denied();
        return values[0];
    }
}
