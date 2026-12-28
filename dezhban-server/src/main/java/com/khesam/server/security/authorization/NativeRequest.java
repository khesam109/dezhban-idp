package com.khesam.server.security.authorization;

import com.khesam.clients.api.ClientPolicy;
import com.khesam.grants.api.NativeFlowStore.Purpose;
import com.khesam.server.security.browser.AuthorizationFlow;

import java.util.*;

import static com.khesam.authentication.security.devicebound.DeviceProof.*;
import static com.khesam.clients.api.ClientPolicy.NATIVE_GRANT;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Only verified server policy supplies revision, audience, issuer and grant. */
public record NativeRequest(String client, Set<String> scopes, String callback, String stateDigest,
                            String pkce, String handle) {
    public NativeRequest {
        scopes = Set.copyOf(scopes);
        check(!client.isBlank() && client.length() <= 100 && !scopes.isEmpty() && scopes.size() <= 32);
        for (String scope : scopes) {
            check(!scope.equals("openid") && scope.matches("[!#-\\[\\]-~]{1,128}"));
        }
        if (handle == null) {
            check(callback != null && callback.length() <= 1000 && decode(stateDigest,32).length == 32
                    && decode(pkce,32).length == 32);
        } else {
            check(callback == null && stateDigest == null && pkce == null && decode(handle,32).length == 32);
        }
    }

    static void check(boolean value) {
        if (!value) throw new IllegalArgumentException("Invalid native request");
    }

    public static UUID uuid(String text) {
        var id = UUID.fromString(text);
        check(id.toString().equals(text));
        return id;
    }

    public static NativeRequest parse(Map<String,String> form) {
        var items = form.get("scope").split(" ", -1);
        check(items.length <= 32 && new HashSet<>(List.of(items)).size() == items.length);
        return new NativeRequest(form.get("client_id"), Set.of(items), form.get("redirect_uri"),
                form.get("state_digest"), form.get("code_challenge"), form.get("device_handle"));
    }

    static NativeRequest browser(AuthorizationFlow flow) {
        return new NativeRequest(flow.clientId(), flow.scopes(), flow.redirect(),
                encode(digest(flow.binding().state().getBytes(UTF_8))), flow.binding().challenge(), null);
    }

    Purpose purpose() { return handle == null ? Purpose.ENROLL : Purpose.SIGN_IN; }

    String commitment(String issuer, UUID id, String nonce, ClientPolicy policy) {
        var parts = new ArrayList<Object>(List.of(policy.refresh() == null ? "2" : "3-dpop", purpose(), issuer, issuer + "/oauth2/token", id,
                decode(nonce,32), policy.id(), client, policy.version(),
                handle == null ? "authorization_code" : NATIVE_GRANT, policy.audience(), scopes.size()));
        parts.addAll(new TreeSet<>(scopes));
        if (handle == null) parts.addAll(List.of(callback, stateDigest, "S256", pkce));
        else parts.add(handle);
        return encode(fields("request", parts.toArray()));
    }

    @Override public String toString() { return "NativeRequest[redacted]"; }
}
