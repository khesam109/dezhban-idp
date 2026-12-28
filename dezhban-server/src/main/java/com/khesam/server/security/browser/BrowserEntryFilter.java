package com.khesam.server.security.browser;

import com.khesam.authentication.api.BrowserPrincipal;
import com.khesam.authentication.api.HardwarePrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.session.TooManyActiveSessionsException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Set;

/** Before CSRF allocation and LogoutFilter. Resolve the deferred context once at the request boundary. */
public final class BrowserEntryFilter extends OncePerRequestFilter {
    private static final System.Logger LOG = System.getLogger(BrowserEntryFilter.class.getName());
    static final String SOURCE = BrowserEntryFilter.class.getName() + ".source";
    private final java.time.Clock clock;
    private final RequestMatcher labOrigin;
    private final boolean enrollmentEnabled;
    private final boolean hardwareEnabled;
    private final boolean webAuthnEnabled;
    private final BrowserPolicy policy;
    private final BrowserThrottle throttle;
    private final SessionEvidenceGuard guard;

    public BrowserEntryFilter(BrowserPolicy policy, BrowserThrottle throttle, SessionEvidenceGuard guard) {
        this(policy, throttle, guard, false, false, false, java.time.Clock.systemUTC(), null);
    }

    public BrowserEntryFilter(BrowserPolicy policy, BrowserThrottle throttle, SessionEvidenceGuard guard,
                              boolean enrollmentEnabled, boolean webAuthnEnabled, boolean hardwareEnabled,
                              java.time.Clock clock, RequestMatcher labOrigin) {
        this.labOrigin = labOrigin;
        this.hardwareEnabled = hardwareEnabled;
        this.webAuthnEnabled = webAuthnEnabled;
        this.clock = clock;
        this.enrollmentEnabled = enrollmentEnabled;
        this.policy = policy;
        this.throttle = throttle;
        this.guard = guard;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        boolean post = "POST".equals(request.getMethod());
        boolean enrollment = enrollmentEnabled && Set.of("/enroll", "/enroll/password").contains(path);
        boolean device = webAuthnEnabled && post && Set.of("/webauthn/login", "/webauthn/options",
                "/webauthn/register", "/webauthn/verify", "/webauthn/confirm", "/webauthn/revoke").contains(path);
        boolean hardware = hardwareEnabled && (post ? Set.of("/sokan/login", "/sokan/challenge")
                : Set.of("/sokan/login", "/sokan/account")).contains(path);
        boolean lab = labOrigin != null && (post ? Set.of("/authorization/cancel",
                "/authorization/consent", "/authorization/disconnect").contains(path)
                : Set.of("/authorization/login", "/authorization/result", "/authorization/restart", "/authorization/consents").contains(path));
        if (labOrigin != null) {
            response.setHeader("Referrer-Policy", "no-referrer");
            response.setHeader("Cache-Control", "no-store");
            if (!labOrigin.matches(request)) {
                response.setStatus(403);
                return;
            }
        }
        boolean allowed = lab || hardware || device || (post ? Set.of("/login", "/logout") : Set.of("/login", "/account")).contains(path);
        if (!request.isSecure() || !(allowed || enrollment) || (!post && !"GET".equals(request.getMethod()))
                || ((enrollment || hardware) && request.getQueryString() != null)) {
            response.setStatus(403);
            return;
        }
        if (post && (request.getQueryString() != null || request.getContentType() == null
                || !"application/x-www-form-urlencoded".equalsIgnoreCase(request.getContentType().split(";", 2)[0].trim()))) {
            response.setStatus(400);
            return;
        }
        if (post && (request.getContentLengthLong() < 0 || request.getContentLengthLong() > (hardware ? 49_152 : device ? 40_960 : 16_384))) {
            response.setStatus(413);
            return;
        }
        // Use the container's peer address. Forwarding headers are never parsed by the application.
        if (lab || path.equals("/login") || enrollment || device || hardware) {
            byte[] tag = throttle.admit((enrollment ? "enroll/" : hardware ? "sokan/" : "")
                    + (post ? "submit" : "form"), request.getRemoteAddr(),
                    post ? policy.submissionsPerMinute() : policy.formsPerMinute());
            if (tag == null) {
                response.setStatus(429);
                return;
            }
            request.setAttribute(SOURCE, tag);
        }
        try {
            if (!eligible(request, response, post, path)) return;
        } catch (TooManyActiveSessionsException exhausted) {
            response.setHeader("Retry-After", "60");
            response.setStatus(503);
            return;
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.ERROR, "Browser admission unavailable ({0})", unavailable.getClass().getSimpleName());
            SecurityContextHolder.clearContext();
            response.setStatus(503);
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean eligible(HttpServletRequest request, HttpServletResponse response, boolean post, String path) {
        var session = request.getSession(false);
        if (session == null && post) {
            response.setStatus(403);
            return false;
        }
        if (session != null && !session.getId().equals(request.getRequestedSessionId())) {
            response.setStatus(409);
            return false;
        }
        var state = LoginFlowStore.existing(session);
        if (state != null) state.discardExpiredBinding(clock.instant());
        // Pin the current request to its arrival state. A delayed anonymous request
        // must never resolve a deferred context installed by another tab mid-request.
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null) {
            if (path.startsWith("/authorization/") && (session == null || path.equals("/authorization/result"))) {
                response.setStatus(409);
                return false;
            }
            if (path.startsWith("/enroll")) {
                if (!post && path.equals("/enroll")) request.getSession(true);
                return true;
            }
            if (state != null && !state.anonymous()) {
                response.setStatus(409);
                return false;
            }
            if (path.equals("/logout") || (path.startsWith("/webauthn/")
                    && !Set.of("/webauthn/options", "/webauthn/login").contains(path))) {
                response.setStatus(403);
                return false;
            }
            if (!post && Set.of("/login", "/sokan/login").contains(path)) request.getSession(true);
            return true;
        }
        if (state == null || !(auth.getPrincipal() instanceof BrowserPrincipal proof)
                || !state.ready(proof.attemptId()) || !session.getId().equals(request.getRequestedSessionId())) {
            SecurityContextHolder.clearContext();
            response.setStatus(409);
            return false;
        }
        if (path.startsWith("/enroll")) {
            response.setStatus(409);
            return false;
        }
        // Never require Oracle availability to invalidate this browser during logout.
        if (path.equals("/logout")) return true;
        // Both populations use the same local result. Its controller spends the winning
        // flow first, then BrowserAccess rechecks evidence. Never redirect stale OAuth to direct login.
        if (path.startsWith("/authorization/")) {
            if (Set.of("/authorization/result", "/authorization/restart", "/authorization/consent").contains(path)) return true;
            if (Set.of("/authorization/consents", "/authorization/disconnect").contains(path)) {
                if (guard.accepts(auth)) return true;
                response.setStatus(403);
                return false;
            }
            response.setStatus(409);
            return false;
        }
        boolean sokan = proof instanceof HardwarePrincipal;
        if (sokan != path.startsWith("/sokan/")) {
            response.setStatus(403);
            return false;
        }
        if (!guard.accepts(auth)) {
            SecurityContextHolder.clearContext();
            session.invalidate();
            response.setStatus(post ? 403 : 303);
            if (!post) response.setHeader("Location", request.getContextPath() + (sokan ? "/sokan/login" : "/login"));
            return false;
        }
        if (Set.of("/login", "/webauthn/options", "/webauthn/login", "/sokan/login", "/sokan/challenge").contains(path)) {
            response.setStatus(post ? 409 : 303);
            if (!post) response.setHeader("Location", request.getContextPath() + (sokan ? "/sokan/account" : "/account"));
            return false;
        }
        return true;
    }
}
