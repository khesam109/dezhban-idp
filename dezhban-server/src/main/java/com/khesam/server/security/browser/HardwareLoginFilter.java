package com.khesam.server.security.browser;

import com.khesam.authentication.api.HardwareTokens.Submission;
import com.khesam.authentication.security.hardware.HardwareAuthentication;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

public final class HardwareLoginFilter extends AbstractAuthenticationProcessingFilter {
    public HardwareLoginFilter(AuthenticationManager manager) {
        super(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/sokan/login"), manager);
    }

    @Override public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response) {
        // LoginAdmissionFilter has already rejected missing and duplicate fields.
        var submission = new Submission(request.getParameter("id"), request.getParameter("format"),
                request.getParameter("certificateSha256"), request.getParameter("signature"));
        var token = new HardwareAuthentication(submission, LoginFlowStore.binding(request));
        token.setDetails(authenticationDetailsSource.buildDetails(request));
        return getAuthenticationManager().authenticate(token);
    }
}
