package com.khesam.server.security.browser;

import com.khesam.authentication.api.WebAuthn;
import com.khesam.authentication.security.webauthn.AttestationPolicy;
import com.khesam.authentication.security.webauthn.DeviceAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.security.SecureRandom;

public final class DeviceLoginFilter extends AbstractAuthenticationProcessingFilter {
    private static final String NONCE = DeviceLoginFilter.class.getName() + ".nonce";
    private static final SecureRandom RANDOM = new SecureRandom();

    public DeviceLoginFilter(AuthenticationManager manager) {
        super(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/webauthn/login"), manager);
    }

    @Override public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response) {
        var token = new DeviceAuthentication(assertion(request), binding(request));
        token.setDetails(authenticationDetailsSource.buildDetails(request));
        return getAuthenticationManager().authenticate(token);
    }

    public static byte[] binding(HttpServletRequest request) {
        var session = request.getSession(false);
        synchronized (session) {
            byte[] nonce = (byte[]) session.getAttribute(NONCE);
            if (nonce == null) {
                nonce = new byte[32];
                RANDOM.nextBytes(nonce);
                session.setAttribute(NONCE, nonce);
            }
            return AttestationPolicy.digest(nonce);
        }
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
