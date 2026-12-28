package com.khesam.clients.domain;

import com.khesam.clients.api.ClientCategory;
import com.khesam.clients.api.ClientPolicy;

import java.net.URI;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Internal configuration, including a sensitive verifier. Never expose this object over HTTP. */
public record Registration(UUID id, String clientId, String name, Instant createdAt, Instant notBefore,
                           long version, String status, ClientCategory category, String mode, String audience,
                           String method, String verifier, Instant expiresAt, Boolean consent, Integer codeSeconds,
                           int tokenSeconds, String format, Set<String> grants, Set<String> redirects, Set<String> scopes,
                           Map<String, ClientPolicy.Scope> catalog, ClientPolicy.RefreshPolicy refresh) {
    // Match the exact operator profile. Never delegate an untrusted encoder ID or an unbounded cost.
    private static final Pattern VERIFIER = Pattern.compile("\\{bcrypt}\\$2[aby]\\$12\\$[./A-Za-z0-9]{53}");

    public Registration {
        catalog = Map.copyOf(catalog);
        grants = Set.copyOf(grants);
        redirects = Set.copyOf(redirects);
        scopes = Set.copyOf(scopes);
    }

    @Override public String toString() {
        return "Registration[id=" + id + ", version=" + version + "]";
    }

    public boolean usableAt(Instant now) {
        if (!"ACTIVE".equals(status) || category == ClientCategory.THIRD_PARTY_MOBILE
                || createdAt.isAfter(now) || (notBefore != null && now.isBefore(notBefore))
                || scopes.isEmpty() || name.isBlank() || audience.isBlank()
                || tokenSeconds < 1 || tokenSeconds > 3600
                || !("self-contained".equals(format) || "reference".equals(format))) return false;

        boolean confidential = "client_secret_basic".equals(method);
        if (confidential) {
            if (verifier == null || !VERIFIER.matcher(verifier).matches()
                    || expiresAt == null || !now.isBefore(expiresAt)) return false;
        } else if (!"none".equals(method) || verifier != null || expiresAt != null) {
            return false;
        }

        // The extra grant is opt-in. A direct SQL edit must satisfy the same profile as publication.
        boolean android = !confidential && category == ClientCategory.FIRST_PARTY_MOBILE
                && Boolean.FALSE.equals(consent) && new ClientPolicy.RefreshPolicy(900, 3600).equals(refresh)
                && grants.equals(Set.of("authorization_code", ClientPolicy.NATIVE_GRANT, "refresh_token"));
        if (refresh != null && (tokenSeconds > 300
                || !"self-contained".equals(format)
                || (!android && (!confidential || category != ClientCategory.SOKAN
                    || !grants.equals(Set.of("authorization_code", "refresh_token")))))) return false;
        if (category == ClientCategory.APPLICATION_PROVIDER) {
            return confidential && "MACHINE".equals(mode) && grants.equals(Set.of("client_credentials"))
                    && redirects.isEmpty() && consent == null && codeSeconds == null;
        }
        // A native signature cannot answer a browser prompt. Sokan issuance requires Basic.
        if (Boolean.TRUE.equals(consent) && (grants.contains(ClientPolicy.NATIVE_GRANT)
                || (category == ClientCategory.SOKAN && !confidential)
                || !catalog.keySet().equals(scopes) || catalog.values().stream().anyMatch(s ->
                    s.version() < 0 || s.description() == null || s.description().isBlank()))) return false;
        return (!confidential || category == ClientCategory.SOKAN)
                && "DELEGATED".equals(mode) && (refresh != null || grants.equals(Set.of("authorization_code"))
                    || (category == ClientCategory.FIRST_PARTY_MOBILE && tokenSeconds <= 300
                        && "self-contained".equals(format)
                        && grants.equals(Set.of("authorization_code", ClientPolicy.NATIVE_GRANT))))
                && consent != null && codeSeconds != null && codeSeconds >= 1 && codeSeconds <= 300
                && !redirects.isEmpty() && redirects.stream().allMatch(Registration::validCallback);
    }

    /** A syntax check cannot prove domain ownership or absence of an open redirect. Verify both offline. */
    static boolean validCallback(String value) {
        if (value.length() > 1000 || value.contains("*") || !value.chars().allMatch(c -> c >= 33 && c <= 126)) {
            return false;
        }
        try {
            var uri = URI.create(value);
            if (!"https".equals(uri.getScheme()) || uri.getRawFragment() != null || uri.getRawUserInfo() != null
                    || uri.getHost() == null || uri.getPort() == 0 || uri.getPort() > 65535
                    || uri.getRawAuthority().endsWith(":")) return false;
            // Accept DNS names only. Numeric forms and IPv6 literals include alternate loopback spellings.
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            int dot = host.lastIndexOf('.');
            return dot > 0 && !host.endsWith(".localhost") && host.substring(dot + 1).matches("[a-z][a-z0-9-]*")
                    && !host.substring(dot + 1).matches("0x[0-9a-f]+");
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    public ClientPolicy policy() {
        return new ClientPolicy(id, clientId, category, audience, notBefore, version, redirects, scopes,
                grants.contains(ClientPolicy.NATIVE_GRANT), Boolean.TRUE.equals(consent), name, catalog, refresh);
    }
}
