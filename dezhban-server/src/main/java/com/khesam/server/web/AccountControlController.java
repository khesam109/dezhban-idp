package com.khesam.server.web;

import com.khesam.access.api.AccountChanges.*;
import com.khesam.server.application.AccountControl;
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
@ConditionalOnProperty(name = "dezhban.admin.control-client-id")
final class AccountControlController {
    private static final Set<String> FIELDS = Set.of("command", "subject", "version", "action", "reason");
    private final AccountControl control;
    private final BrowserThrottle actors;

    AccountControlController(AccountControl control, Clock clock) {
        this.control = control;
        actors = new BrowserThrottle(clock);
    }

    @PostMapping("/admin/accounts/change")
    ResponseEntity<Receipt> change(HttpServletRequest request, @AuthenticationPrincipal OAuth2AuthenticatedPrincipal actor) {
        if (actors.admit("account-change", actor.getName(), 60) == null) return ResponseEntity.status(429).build();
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
            System.getLogger(AccountControlController.class.getName()).log(System.Logger.Level.WARNING,
                    "Account change unavailable ({0})", unavailable.getClass().getSimpleName());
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
        return response.body(status == 200 ? receipt : null);
    }

    static Command parse(Map<String, String[]> params) {
        if (!params.keySet().equals(FIELDS) || params.values().stream().anyMatch(values -> values.length != 1))
            throw new IllegalArgumentException();
        String version = params.get("version")[0];
        if (!version.matches("0|[1-9][0-9]{0,18}")) throw new IllegalArgumentException();
        return new Command(uuid(params.get("command")[0]), uuid(params.get("subject")[0]), Long.parseLong(version),
                Action.valueOf(params.get("action")[0]), Reason.valueOf(params.get("reason")[0]));
    }

    private static UUID uuid(String text) {
        var id = UUID.fromString(text);
        if (!id.toString().equals(text)) throw new IllegalArgumentException();
        return id;
    }
}
