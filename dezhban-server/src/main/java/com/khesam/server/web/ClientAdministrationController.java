package com.khesam.server.web;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientReviews.*;
import com.khesam.server.application.ClientAdministration;
import com.khesam.server.security.admin.SupportIntrospector;
import com.khesam.server.security.browser.BrowserThrottle;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.web.bind.annotation.*;

import java.time.*;
import java.util.*;

@RestController
@org.springframework.context.annotation.Profile(SupportIntrospector.PROFILE)
@ConditionalOnProperty(name = "dezhban.admin.management-client-id")
final class ClientAdministrationController {
    private static final System.Logger LOG = System.getLogger(ClientAdministrationController.class.getName());
    private final ClientAdministration service;
    private final BrowserThrottle actors;

    ClientAdministrationController(ClientAdministration service, Clock clock) {
        this.service = service;
        actors = new BrowserThrottle(clock);
    }

    @PostMapping("/admin/clients")
    ResponseEntity<?> handle(HttpServletRequest request, @AuthenticationPrincipal OAuth2AuthenticatedPrincipal actor) {
        if (actors.admit("clients", actor.getName(), 60) == null) return ResponseEntity.status(429).build();
        try {
            var fields = request.getParameterMap();
            if (fields.keySet().equals(Set.of("lookup"))) return ResponseEntity.ok(service.lookup(uuid(one(fields, "lookup"))));
            if (fields.keySet().equals(Set.of("status"))) return ResponseEntity.ok(service.status(uuid(one(fields, "status"))));
            return ResponseEntity.ok(service.submit(parse(fields)));
        } catch (IllegalArgumentException | DateTimeException invalid) {
            LOG.log(System.Logger.Level.INFO, "Invalid client administration form");
            return ResponseEntity.badRequest().build();
        } catch (Protected | AccessDeniedException denied) {
            LOG.log(System.Logger.Level.INFO, "Client administration access denied");
            return ResponseEntity.status(403).build();
        } catch (Missing missing) {
            return ResponseEntity.notFound().build();
        } catch (Conflict conflict) {
            return ResponseEntity.status(409).build();
        } catch (RuntimeException unavailable) {
            LOG.log(System.Logger.Level.WARNING,
                    "Client administration unavailable ({0})", unavailable.getClass().getSimpleName());
            return ResponseEntity.status(503).build();
        }
    }

    static Command parse(Map<String, String[]> fields) {
        var f = new HashMap<>(fields);
        var action = Action.valueOf(take(f, "action"));
        var command = uuid(take(f, "command"));
        var target = action == Action.CREATE ? null : uuid(take(f, "target"));
        String client = take(f, "clientId");
        String version = take(f, "version");
        if (!version.matches("0|[1-9][0-9]{0,18}")) throw new IllegalArgumentException();
        Instant expiry = f.containsKey("secretExpiresAt") ? Instant.parse(take(f, "secretExpiresAt")) : null;
        Profile p = null;
        if (action.full()) {
            var category = ClientCategory.valueOf(take(f, "category"));
            boolean machine = category == ClientCategory.APPLICATION_PROVIDER;
            Boolean consent = machine ? null : switch (take(f, "consent")) {
                case "true" -> true;
                case "false" -> false;
                default -> throw new IllegalArgumentException();
            };
            p = new Profile(take(f, "name"), category, take(f, "audience"),
                    category == ClientCategory.FIRST_PARTY_MOBILE ? "none" : "client_secret_basic",
                    consent, machine ? null : seconds(take(f, "codeSeconds")), seconds(take(f, "tokenSeconds")),
                    "self-contained", machine ? Set.of() : values(f, "redirect"), values(f, "scope"));
        }
        // Never accept credentials, caller attribution, grant names or silently ignored settings.
        if (!f.isEmpty()) throw new IllegalArgumentException();
        return new Command(command, target, client, Long.parseLong(version), action, p, expiry);
    }

    private static int seconds(String value) {
        if (!value.matches("[1-9][0-9]{0,2}")) throw new IllegalArgumentException();
        return Integer.parseInt(value);
    }

    private static String take(Map<String, String[]> fields, String key) {
        var value = one(fields, key);
        fields.remove(key);
        return value;
    }

    private static String one(Map<String, String[]> fields, String key) {
        var values = fields.get(key);
        if (values == null || values.length != 1 || values[0].isBlank()) throw new IllegalArgumentException();
        return values[0];
    }

    private static Set<String> values(Map<String, String[]> fields, String key) {
        var values = fields.remove(key);
        if (values == null || values.length == 0) throw new IllegalArgumentException();
        return Set.of(values);
    }

    private static UUID uuid(String text) {
        var id = UUID.fromString(text);
        if (!id.toString().equals(text)) throw new IllegalArgumentException();
        return id;
    }
}
