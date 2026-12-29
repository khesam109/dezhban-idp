package com.khesam.server.web;

import com.khesam.access.api.RoleChanges.*;
import com.khesam.server.application.RoleDelegation;
import com.khesam.server.security.admin.SupportIntrospector;
import com.khesam.server.security.browser.BrowserThrottle;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.web.bind.annotation.*;

import java.time.Clock;
import java.util.*;

@RestController
@Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.role-client-id")
final class RoleDelegationController {
    private static final Set<String> GRANT = Set.of("command", "subject", "version", "action", "reason", "role");
    private static final Set<String> REVOKE = Set.of("command", "subject", "version", "action", "reason", "role", "assignment");
    record Result(UUID id, String version, String assignment) {}
    private final RoleDelegation control;
    private final BrowserThrottle actors;

    RoleDelegationController(RoleDelegation control, Clock clock) {
        this.control = control;
        actors = new BrowserThrottle(clock);
    }

    @PostMapping("/admin/accounts/roles")
    ResponseEntity<Result> change(HttpServletRequest request, @AuthenticationPrincipal OAuth2AuthenticatedPrincipal actor) {
        if (actors.admit("role-change", actor.getName(), 60) == null) return ResponseEntity.status(429).build();
        Command input;
        try {
            input = parse(request.getParameterMap());
        } catch (IllegalArgumentException invalid) {
            return ResponseEntity.badRequest().build();
        }
        Receipt receipt;
        try {
            receipt = control.execute(input);
        } catch (AccessDeniedException forbidden) {
            return ResponseEntity.status(403).build();
        } catch (RuntimeException unavailable) {
            System.getLogger(RoleDelegationController.class.getName()).log(System.Logger.Level.WARNING,
                    "Role change unavailable ({0})", unavailable.getClass().getSimpleName());
            return ResponseEntity.status(503).build();
        }
        int status = switch (receipt.outcome()) {
            case APPLIED -> 200;
            case NOT_FOUND -> 404;
            case CONFLICT -> 409;
            case DENIED -> 403;
        };
        var response = ResponseEntity.status(status);
        if (receipt.id() != null) response.header("X-Request-Id", receipt.id().toString());
        // Exact decimal strings preserve long values across a JavaScript panel.
        return response.body(status == 200
                ? new Result(receipt.id(), receipt.version().toString(), receipt.assignment().toString()) : null);
    }

    static Command parse(Map<String, String[]> params) {
        boolean revoke = params.keySet().equals(REVOKE);
        if ((!revoke && !params.keySet().equals(GRANT)) || params.values().stream().anyMatch(values -> values.length != 1))
            throw new IllegalArgumentException();
        return new Command(uuid(params.get("command")[0]), uuid(params.get("subject")[0]),
                number(params.get("version")[0]), params.get("role")[0], Action.valueOf(params.get("action")[0]),
                Reason.valueOf(params.get("reason")[0]), revoke ? number(params.get("assignment")[0]) : null);
    }

    private static long number(String text) {
        if (!text.matches("0|[1-9][0-9]{0,18}")) throw new IllegalArgumentException();
        return Long.parseLong(text);
    }

    private static UUID uuid(String text) {
        var id = UUID.fromString(text);
        if (!id.toString().equals(text)) throw new IllegalArgumentException();
        return id;
    }
}
