package com.khesam.server.config;

import com.khesam.authentication.api.HardwareTokens;
import com.khesam.clients.api.ClientRegistry;
import com.khesam.clients.security.RenewalPilot;
import com.khesam.grants.api.RefreshStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import com.khesam.grants.api.GrantStore;
import com.khesam.grants.api.SigningKeyUsage;
import com.khesam.grants.api.ConsentStore;
import com.khesam.server.security.authorization.*;
import com.khesam.server.security.browser.BrowserPolicy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.*;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.interfaces.*;
import java.time.Clock;
import java.util.*;

@Configuration(proxyBeanMethods = false)
@Profile("authorization-code & !migrate & !hardware-provision")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class IssuingConfiguration {
    @Bean
    @Profile(ConsentService.PROFILE + " & hardware")
    @ConditionalOnProperty(name = "dezhban.refresh.client-id")
    RenewalPilot renewalPilot(@Value("${dezhban.refresh.client-id}") String id,
                              @Value("${dezhban.refresh.issuing:false}") boolean issuing,
                              @Value("${dezhban.lifecycle.client-revocation:false}") boolean revocation) {
        if (!revocation) throw new IllegalStateException("Refresh requires client revocation");
        return new RenewalPilot(id, issuing);
    }

    @Bean
    CodeIssuer codeIssuer(AuthorizationServerSettings settings, RegisteredClientRepository clients,
                          ClientRegistry registry, GrantStore store, Clock clock, ObjectProvider<NativeFlowService> nativeFlows,
                          ConsentStore consents) {
        return new CodeIssuer(settings, clients, registry, store, clock, nativeFlows.getIfAvailable(), consents);
    }

    @Bean
    @Profile("native-oauth & token-lifecycle & !authorization-lab")
    @ConditionalOnProperty(name = "dezhban.android.client-id")
    AndroidExchange androidExchange(com.khesam.clients.security.AndroidPilot pilot, Clock clock,
            RegisteredClientRepository clients, com.khesam.grants.api.DpopStore store, NativeFlowService flows,
            SigningMaterial signing, @Value("${dezhban.lifecycle.client-revocation:false}") boolean withdrawal) {
        if (!withdrawal || !flows.available()) throw new IllegalStateException("Android trust and withdrawal required");
        return new AndroidExchange(pilot, clock, clients, store, flows, signing.generator(), signing.kid());
    }

    @Bean
    @Order(4)
    SecurityFilterChain tokenExchange(HttpSecurity http, AuthorizationServerSettings settings,
            RegisteredClientRepository clients, GrantStore store, DelegationDecision decision, Clock clock, BrowserPolicy policy,
            ObjectProvider<NativeFlowService> nativeFlows, SigningMaterial material,
            Optional<RenewalPilot> pilot, ObjectProvider<HardwareTokens> hardware, RefreshStore refresh,
            RefreshEligibility eligibility, ObjectProvider<AndroidExchange> mobile) throws Exception {
        var android = mobile.getIfAvailable();
        var generator = material.generator();
        var kid = material.kid();
        var lookup = new CodeLookup(store, clients, settings.getIssuer() + settings.getAuthorizationEndpoint());
        var renewal = pilot.filter(RenewalPilot::issuing)
                .map(p -> new RefreshExchangeProvider(refresh, eligibility, hardware.getObject(), generator, kid, clock))
                .orElse(null);
        var exchange = new CodeExchangeProvider(store, lookup, decision, generator, kid, renewal, android);
        var basic = new ClientSecretAuthenticationProvider(clients, lookup);
        // Operator-managed bcrypt cost 12. Password migration and auto-upgrade belong only to end users.
        basic.setPasswordEncoder(new DelegatingPasswordEncoder("bcrypt", Map.of("bcrypt", new BCryptPasswordEncoder(12))));
        var flows = nativeFlows.getIfAvailable();
        boolean enabled = flows != null && flows.available();
        var admission = new TokenAdmissionFilter(AuthorizationRequestPolicy.issuer(settings.getIssuer()), clock, policy, enabled, renewal != null, android);
        return http.securityMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/oauth2/token"))
                .oauth2AuthorizationServer(server -> server.authorizationServerSettings(settings)
                        .registeredClientRepository(clients).authorizationService(lookup).tokenGenerator(generator)
                        .clientAuthentication(c -> c.authenticationConverters(list -> {
                            list.clear();
                            if (android != null) list.add(android);
                            if (enabled) list.add(new NativeClientAuthenticationConverter());
                            list.add(new ClientSecretBasicAuthenticationConverter());
                            list.add(new PublicClientAuthenticationConverter());
                        }).authenticationProviders(list -> {
                            list.clear();
                            if (android != null) list.add(android.provider());
                            if (enabled) list.add(new NativeClientAuthenticationProvider(flows));
                            list.add(basic);
                            list.add(new PublicClientAuthenticationProvider(clients, lookup));
                        }).errorResponseHandler(TokenAdmissionFilter::failure))
                        .tokenEndpoint(t -> t.accessTokenRequestConverters(list -> {
                            list.clear();
                            if (enabled) list.add(new NativeGrantConverter());
                            if (renewal != null || android != null) list.add(new OAuth2RefreshTokenAuthenticationConverter());
                            list.add(new OAuth2AuthorizationCodeAuthenticationConverter());
                        }).authenticationProviders(list -> {
                            // No fallback to a grant provider without the Oracle one-use guard.
                            list.clear();
                            if (enabled) list.add(new NativeGrantAuthenticationProvider(flows, generator, kid, android));
                            if (android != null) list.add(android.provider());
                            if (renewal != null) list.add(renewal);
                            list.add(exchange);
                        }).errorResponseHandler(TokenAdmissionFilter::failure)))
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .logout(AbstractHttpConfigurer::disable)
                .addFilterBefore(admission, SecurityContextHolderFilter.class)
                .authorizeHttpRequests(r -> r.anyRequest().authenticated())
                .build();
    }

    record SigningMaterial(String kid, JwtGenerator generator, Map<String, RSAPublicKey> verificationKeys,
                           java.time.Instant expiresAt) {}

    @Bean @Lazy(false)
    SigningMaterial signingMaterial(@Value("${dezhban.authorization.signing-store}") Path path,
            @Value("${dezhban.authorization.signing-password}") String passphrase,
            @Value("${dezhban.authorization.key-id}") String kid,
            @Value("${dezhban.authorization.previous-key-ids:}") String previous,
            ObjectProvider<SigningKeyPolicy> guard, SigningKeyUsage usage, Clock clock) throws Exception {
        var policy = guard.getIfAvailable();
        char[] password = passphrase.toCharArray();
        try {
            if (!path.isAbsolute() || password.length == 0 || !kid.matches("[A-Za-z0-9._-]{1,128}")) {
                throw new IllegalArgumentException("Invalid signing configuration");
            }
            var store = KeyStore.getInstance("PKCS12");
            try (var input = java.nio.file.Files.newInputStream(path)) { store.load(input, password); }
            var certificate = (X509Certificate) store.getCertificate(kid);
            if (certificate == null || !(certificate.getPublicKey() instanceof RSAPublicKey pub)
                    || !(store.getKey(kid, password) instanceof RSAPrivateKey key)
                    || pub.getModulus().bitLength() < 3072 || !pub.getModulus().equals(key.getModulus())
                    || (certificate.getKeyUsage() != null && !certificate.getKeyUsage()[0])) {
                throw new IllegalArgumentException("Require a matching RSA signing key of at least 3072 bits");
            }
            certificate.checkValidity();
            var encoder = NimbusJwtEncoder.withKeyPair(pub, key).algorithm(SignatureAlgorithm.RS256)
                    .jwkPostProcessor(builder -> builder.keyID(kid)).build();
            var generator = new JwtGenerator(encoder);
            generator.setJwtCustomizer(context -> {
                // Refuse to mint a JWT that outlives the configured signing certificate.
                var expires = context.getClaims().build().getExpiresAt();
                // Bound the signed exp itself. Shortening only the Oracle row would leave
                // offline verifiers accepting a credential past the original hardware ceiling.
                java.time.Instant ceiling = context.getAuthorization().getAttribute(RefreshExchangeProvider.CEILING);
                if (ceiling != null && expires != null && expires.isAfter(ceiling)) {
                    expires = ceiling;
                    context.getClaims().expiresAt(ceiling);
                }
                if (expires == null || expires.isAfter(certificate.getNotAfter().toInstant())) {
                    throw new IllegalStateException("Signing certificate renewal required");
                }
                String jkt = context.getAuthorization().getAttribute(AndroidExchange.JKT);
                if (jkt != null) context.getClaims().claim("cnf", Map.of("jkt", jkt));
                String audience = context.getAuthorization().getAttribute(CodeLookup.AUDIENCE);
                context.getJwsHeader().type("at+jwt").keyId(kid);
                context.getClaims().audience(List.of(audience))
                        .claim("client_id", context.getRegisteredClient().getClientId())
                        .claim("scope", String.join(" ", new TreeSet<>(context.getAuthorizedScopes())));
            });
            // A JWT header may select only an explicitly configured local key. Never follow a token URL.
            Map<String, RSAPublicKey> keys = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            keys.put(kid, pub);
            var certificates = new HashMap<String, X509Certificate>();
            certificates.put(kid, certificate);
            if (!previous.isBlank()) {
                for (String id : previous.split(",", -1)) {
                    if (!id.matches("[A-Za-z0-9._-]{1,128}") || !store.isCertificateEntry(id)
                            || !(store.getCertificate(id) instanceof X509Certificate prior)
                            || !(prior.getPublicKey() instanceof RSAPublicKey old)
                            || old.getModulus().bitLength() < 3072
                            || (prior.getKeyUsage() != null && !prior.getKeyUsage()[0])
                            || keys.putIfAbsent(id, old) != null)
                        throw new IllegalArgumentException("Invalid previous public signing certificate");
                    prior.checkValidity();
                    certificates.put(id, prior);
                }
            }
            if (policy != null) {
                // All configured aliases were resolved from this store. An extra entry
                // could retain the former private key on the serving host.
                if (store.size() != certificates.size())
                    throw new IllegalStateException("Unexpected signing store entries");
                policy.verify(Map.copyOf(certificates), usage, clock);
            }
            return new SigningMaterial(kid, generator, Map.copyOf(keys), certificate.getNotAfter().toInstant());
        } catch (IOException | GeneralSecurityException unavailable) {
            // Provider errors can contain private paths, aliases and certificate details.
            if (policy != null) throw new IllegalStateException("Signing material unavailable");
            throw unavailable;
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
