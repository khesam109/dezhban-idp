package com.khesam.server.security.authorization;

import com.khesam.authentication.api.DeviceBound.Response;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;

import static com.khesam.server.security.authorization.NativeRequest.*;

/** One exact form per operation. Reject duplicate parameters before any converter sees a first value. */
public record NativeForm(NativeRequest request, Map<String,String> values) {
    public static final String SOURCE = NativeForm.class.getName() + ".source";

    public static NativeForm read(HttpServletRequest http, String operation) {
        var parameters = http.getParameterMap();
        boolean login = parameters.containsKey("device_handle");
        var expected = new HashSet<>(Set.of("client_id", "scope"));
        if (login) expected.add("device_handle");
        else expected.addAll(Set.of("redirect_uri", "state_digest", "code_challenge"));
        if (!operation.equals("prepare")) expected.addAll(Set.of("flow_id", "installation_signature"));
        switch (operation) {
            case "prepare" -> { }
            case "attest" -> {
                expected.addAll(Set.of("installation_key", "evidence"));
                if (parameters.containsKey("dpop_key")) expected.addAll(Set.of("dpop_key", "dpop_evidence"));
            }
            case "challenge" -> { if (!login) expected.add("code_digest"); }
            case "confirm" -> {
                check(!login);
                expected.addAll(Set.of("challenge_id", "credential_signature", "code_digest",
                        "credential_key", "label", "evidence"));
            }
            case "token" -> {
                check(login);
                expected.addAll(Set.of("grant_type", "challenge_id", "credential_signature"));
            }
            default -> throw new IllegalArgumentException("Invalid route");
        }
        check(parameters.keySet().equals(expected));
        var values = new HashMap<String,String>();
        parameters.forEach((name, items) -> {
            check(items.length == 1 && !items[0].isBlank());
            int limit = switch (name) {
                case "scope" -> 4127;
                case "redirect_uri" -> 1000;
                case "evidence", "dpop_evidence" -> 87382;
                case "label" -> 64;
                default -> 128;
            };
            check(items[0].length() <= limit && (name.equals("label")
                    || items[0].chars().allMatch(c -> c >= 32 && c <= 126)));
            values.put(name, items[0]);
        });
        return new NativeForm(NativeRequest.parse(values), Map.copyOf(values));
    }

    public UUID id() { return uuid(values.get("flow_id")); }
    public Response response() {
        return new Response(uuid(values.get("challenge_id")), values.get("installation_signature"),
                values.get("credential_signature"));
    }
    @Override public String toString() { return "NativeForm[redacted]"; }
}
