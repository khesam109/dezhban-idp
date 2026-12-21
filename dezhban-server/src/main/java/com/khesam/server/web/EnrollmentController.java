package com.khesam.server.web;

import com.khesam.authentication.api.Enrollments;
import com.khesam.authentication.api.Mofatesh;
import com.khesam.server.security.browser.LoginFlowStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Profile;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.time.Clock;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;

@Controller
@Profile("enrollment & !migrate")
public final class EnrollmentController {
    private final Enrollments enrollments;
    private final LoginFlowStore flows;
    private final HttpSessionCsrfTokenRepository csrf;
    private final BrowserPages pages;
    private final Clock clock;
    private final String confirm;
    private final String password;
    private final String expired;

    EnrollmentController(Enrollments enrollments, LoginFlowStore flows, HttpSessionCsrfTokenRepository csrf,
                         BrowserPages pages, Clock clock) throws IOException {
        this.enrollments = enrollments;
        this.flows = flows;
        this.csrf = csrf;
        this.pages = pages;
        this.clock = clock;
        this.confirm = BrowserPages.template("enroll");
        this.password = BrowserPages.template("password");
        this.expired = BrowserPages.template("expired");
    }

    @PostMapping(value = "/internal/mobile-enrollments", produces = "application/json")
    @ResponseBody
    public Enrollments.Handoff issue(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        if (request.getQueryString() != null || !"text/plain".equalsIgnoreCase(request.getContentType())
                || request.getContentLengthLong() < 1 || request.getContentLengthLong() > 128) {
            response.setStatus(400);
            return null;
        }
        // Only a locator crosses this boundary. Fetch all claims from the authenticated source.
        var result = enrollments.issue(new String(request.getInputStream().readNBytes(129), UTF_8));
        response.setStatus(201);
        return result;
    }

    @GetMapping("/enroll")
    public void start(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (flows.enrollment(request.getSession(false)) != null) {
            response.setStatus(409);
            return;
        }
        pages.render(request, response, confirm);
    }

    @PostMapping("/enroll")
    public void claim(HttpServletRequest request, HttpServletResponse response) {
        if (!form(request, "_csrf", "ticket", "code")) {
            response.setStatus(400);
            return;
        }
        var session = request.getSession(false);
        try (var reservation = flows.reserve(session, request.getRequestedSessionId(), null)) {
            if (reservation == null) {
                response.setStatus(409);
                return;
            }
            var bound = enrollments.claim(request.getParameter("ticket"), request.getParameter("code"));
            try {
                // A restricted grant changes privilege even though Spring's principal stays anonymous.
                var old = session.getId();
                if (old.equals(request.changeSessionId())) throw new IllegalStateException();
                csrf.saveToken(null, request, response);
                reservation.bind(bound);
                response.setStatus(204);
            } catch (RuntimeException lost) {
                session.invalidate();
                throw lost;
            }
        }
    }

    @GetMapping("/enroll/password")
    public void setup(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var session = request.getSession(false);
        var binding = flows.enrollment(session);
        if (binding == null || !clock.instant().isBefore(binding.expiresAt())) {
            if (binding != null) session.invalidate();
            expired(request, response);
            return;
        }
        pages.render(request, response, password.replace("{{error}}", ""));
    }

    @PostMapping("/enroll/password")
    public void complete(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!form(request, "_csrf", "password", "confirmation")) {
            response.setStatus(400);
            return;
        }
        var session = request.getSession(false);
        var binding = flows.enrollment(session);
        if (binding == null) {
            expired(request, response);
            return;
        }
        try (var reservation = flows.reserve(session, request.getRequestedSessionId(), binding)) {
            if (reservation == null) {
                response.setStatus(409);
                return;
            }
            var raw = request.getParameter("password");
            var result = raw.equals(request.getParameter("confirmation"))
                    ? enrollments.complete(binding, raw) : Enrollments.Result.WEAK_PASSWORD;
            if (result == Enrollments.Result.WEAK_PASSWORD && clock.instant().isBefore(binding.expiresAt())) {
                response.setStatus(422);
                pages.render(request, response, password.replace("{{error}}",
                        "<p role=\"alert\">Choose a longer, uncommon password and enter it identically twice.</p>"));
                return;
            }
            session.invalidate();
            if (result == Enrollments.Result.COMPLETED) {
                response.setStatus(303);
                response.setHeader("Location", request.getContextPath() + "/login");
            } else {
                expired(request, response);
            }
        }
    }

    private boolean form(HttpServletRequest request, String... names) {
        var parameters = request.getParameterMap();
        return parameters.keySet().equals(Set.of(names)) && parameters.values().stream().allMatch(v -> v.length == 1);
    }

    private void expired(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setStatus(410);
        pages.render(request, response, expired);
    }

    @ExceptionHandler(Mofatesh.Rejected.class)
    public void refused(HttpServletResponse response) { response.setStatus(403); }

    @ExceptionHandler(RuntimeException.class)
    public void unavailable(RuntimeException failure, HttpServletResponse response) {
        System.getLogger(EnrollmentController.class.getName()).log(System.Logger.Level.ERROR,
                "Enrollment unavailable ({0})", failure.getClass().getSimpleName());
        response.setStatus(503);
    }
}
