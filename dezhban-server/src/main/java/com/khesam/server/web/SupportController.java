package com.khesam.server.web;

import com.khesam.access.api.MobileAccountReads.*;
import com.khesam.server.application.AccountLookup;
import com.khesam.server.security.admin.SupportIntrospector;
import com.khesam.server.security.browser.BrowserThrottle;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.web.bind.annotation.*;

import java.time.Clock;
import java.util.UUID;

@RestController
@Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.client-id")
final class SupportController {
    private final AccountLookup lookup;
    private final BrowserThrottle actors;

    SupportController(AccountLookup lookup, Clock clock) {
        this.lookup = lookup;
        actors = new BrowserThrottle(clock);
    }

    @PostMapping("/admin/accounts/lookup")
    ResponseEntity<Account> lookup(HttpServletRequest request, @AuthenticationPrincipal OAuth2AuthenticatedPrincipal principal) {
        Operator actor = principal.getAttribute("operator");
        if (actors.admit("operator", actor.subject().toString(), 60) == null) return ResponseEntity.status(429).build();
        var params = request.getParameterMap();
        var subjects = params.get("subject");
        if (params.size() != 1 || subjects == null || subjects.length != 1) return ResponseEntity.badRequest().build();
        UUID target;
        try {
            target = UUID.fromString(subjects[0]);
            if (!target.toString().equals(subjects[0])) return ResponseEntity.badRequest().build();
        } catch (IllegalArgumentException invalid) {
            return ResponseEntity.badRequest().build();
        }
        var id = UUID.randomUUID();
        Decision decision;
        try {
            decision = lookup.decide(id, actor, target);
        } catch (RuntimeException unavailable) {
            // Includes insert and commit failures. Never send a partial result or JDBC diagnostics.
            System.getLogger(SupportController.class.getName()).log(System.Logger.Level.WARNING,
                    "Support decision unavailable ({0})", unavailable.getClass().getSimpleName());
            return ResponseEntity.status(503).build();
        }
        int status = switch (decision.outcome()) {
            case ALLOWED -> 200;
            case NOT_FOUND -> 404;
            case DENIED -> 403;
        };
        var result = ResponseEntity.status(status).header("X-Request-Id", id.toString());
        if (decision.version() != null) result.header("X-Account-Version", decision.version().toString());
        return result.body(decision.account());
    }
}
