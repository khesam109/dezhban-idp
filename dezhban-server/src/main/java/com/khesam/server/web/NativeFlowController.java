package com.khesam.server.web;

import com.khesam.authentication.api.DeviceBound.Enrollment;
import com.khesam.authentication.domain.DeviceDenied;
import com.khesam.server.security.authorization.*;
import com.khesam.server.security.browser.*;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.*;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.time.Clock;
import java.util.Map;

@RestController
@Profile("native-oauth & authorization-code & !authorization-lab & !migrate & !hardware-provision")
final class NativeFlowController {
    private final NativeFlowService service;
    private final BrowserThrottle throttle;
    private final int limit;
    private final URI issuer;

    NativeFlowController(NativeFlowService service, Clock clock, BrowserPolicy policy, AuthorizationServerSettings settings) {
        this.service = service;
        throttle = new BrowserThrottle(clock);
        limit = policy.submissionsPerMinute();
        issuer = AuthorizationRequestPolicy.issuer(settings.getIssuer());
    }

    @PostMapping({"/native/prepare", "/native/attest", "/native/challenge", "/native/confirm"})
    ResponseEntity<?> operation(HttpServletRequest http, HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        if (!service.available() || !AuthorizationRequestPolicy.matchesOrigin(issuer, http)
                || http.getDispatcherType() != DispatcherType.REQUEST || http.getQueryString() != null
                || http.getHeader("Authorization") != null || http.getHeader("Cookie") != null
                || http.getHeader("Transfer-Encoding") != null || http.getContentType() == null
                || !"application/x-www-form-urlencoded".equalsIgnoreCase(http.getContentType().split(";",2)[0].trim())
                || http.getContentLengthLong() < 1 || http.getContentLengthLong() > 196608) {
            return ResponseEntity.status(403).build();
        }
        var source = throttle.admit("native", http.getRemoteAddr(), limit);
        if (source == null) return ResponseEntity.status(429).build();
        try {
            var operation = http.getRequestURI().substring("/native/".length());
            var form = NativeForm.read(http, operation);
            var v = form.values();
            var request = form.request();
            return switch (operation) {
                case "prepare" -> ResponseEntity.ok(service.prepare(request));
                case "attest" -> {
                    service.attest(form.id(), request, v.get("installation_key"), v.get("evidence"),
                            v.get("installation_signature"), v.get("dpop_key"), v.get("dpop_evidence"));
                    yield ResponseEntity.noContent().build();
                }
                case "challenge" -> ResponseEntity.ok(service.challenge(form.id(), request, source,
                        v.get("code_digest"), v.get("installation_signature")));
                case "confirm" -> {
                    var device = service.confirm(form.id(), request, source, v.get("code_digest"), form.response(),
                            new Enrollment(v.get("credential_key"), v.get("label"), v.get("evidence")));
                    yield ResponseEntity.ok(Map.of("device_handle", device.handle()));
                }
                default -> ResponseEntity.badRequest().build();
            };
        } catch (IllegalArgumentException | DeviceDenied rejected) {
            return ResponseEntity.badRequest().body(Map.of("error","invalid_request"));
        } catch (RuntimeException unavailable) {
            return ResponseEntity.status(503).build();
        }
    }
}
