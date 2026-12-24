package com.khesam;

import com.khesam.clients.api.*;
import com.khesam.clients.security.DezhbanRegisteredClients;
import com.khesam.server.security.authorization.AuthorizationRequestPolicy;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.net.URI;
import java.util.*;

import static com.khesam.clients.api.ClientCategory.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "spring.profiles.active=authorization-lab", "dezhban.authorization.issuer=https://issuer.example",
        "spring.datasource.url=jdbc:h2:mem:authorization", "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=none", "spring.datasource.hikari.connection-init-sql="
})
@AutoConfigureMockMvc
class AuthorizationLabTest {
    private static final String CALLBACK = "https://mobile.example/callback";
    private static final String VALID = "/oauth2/authorize?client_id=mobile&response_type=code&redirect_uri="
            + CALLBACK + "&state=opaque&scope=read&code_challenge_method=S256&code_challenge=" + "A".repeat(43);

    @Autowired MockMvc mvc;
    @MockitoBean RegisteredClientRepository clients;
    @MockitoBean(name = "noGrants") OAuth2AuthorizationService grants;
    @MockitoBean(name = "noTokens") OAuth2TokenGenerator<?> tokens;

    @BeforeEach void registry() {
        for (var category : ClientCategory.values()) {
            String name = category == FIRST_PARTY_MOBILE ? "mobile" : category.name();
            var client = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(name)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(category == APPLICATION_PROVIDER ? AuthorizationGrantType.CLIENT_CREDENTIALS
                            : AuthorizationGrantType.AUTHORIZATION_CODE)
                    .scope("read").redirectUri(CALLBACK)
                    .clientSettings(ClientSettings.builder().requireProofKey(true)
                            .setting(DezhbanRegisteredClients.REVISION, 1L)
                            .setting(DezhbanRegisteredClients.CATEGORY, category.name()).build()).build();
            when(clients.findByClientId(name)).thenReturn(client);
        }
    }

    private MockHttpServletRequestBuilder request(String path) {
        return get(URI.create("https://issuer.example:443" + path)).secure(true);
    }

    @AfterEach void noIssuance() {
        verifyNoInteractions(grants, tokens);
    }

    @Test void orderAndLocalHandoff(@Autowired FilterChainProxy security) throws Exception {
        assertThat(security.getFilterChains()).hasSize(3);
        assertThat(security.getFilterChains().getFirst().getFilters().stream()
                .map(f -> f.getClass().getSimpleName()).toList()).containsSubsequence("AuthorizationRequestPolicy",
                "OAuth2AuthorizationCodeRequestPreValidationFilter", "AuthorizationInteractionFilter",
                "AuthorizationFilter", "OAuth2AuthorizationEndpointFilter");
        var result = mvc.perform(request(VALID)).andExpect(status().isSeeOther())
                .andExpect(header().string("Referrer-Policy", "no-referrer")).andReturn();
        assertThat(result.getResponse().getHeader("Location")).matches("/authorization/login[?]flow=[a-f0-9-]{36}");
        verify(clients, times(1)).findByClientId("mobile");
    }

    @Test void malformedAndIneligibleRequestsAreLocalAndStateless() throws Exception {
        for (String invalid : List.of(VALID + "&client_id=other", VALID + "&request_uri=blocked",
                VALID + "&code_verifier=secret", VALID + "&prompt=login", VALID + "&response_mode=form_post",
                VALID.replace("state=opaque", "state="), VALID.replace("opaque", "x".repeat(513)),
                VALID.replace("&scope=read", ""), VALID.replace("scope=read", "scope=read%20read"),
                VALID.replace("scope=read", "scope=" + "x".repeat(8200)), VALID.replace("S256", "plain"),
                VALID.replace("scope=read", "scope=write"), VALID.replace("=code&", "=token&"),
                VALID.replace("client_id=mobile", "client_id=unknown"), VALID.replace(CALLBACK, CALLBACK + "/"),
                VALID.replace("A".repeat(43), "A".repeat(42)), VALID.substring(0, VALID.length()-1) + "B",
                VALID.replace("client_id=mobile", "client_id=APPLICATION_PROVIDER"),
                VALID.replace("client_id=mobile", "client_id=THIRD_PARTY_MOBILE"),
                VALID.replace("client_id=mobile", "client_id=SOKAN"))) {
            var result = mvc.perform(request(invalid)).andReturn();
            assertThat(result.getResponse().getStatus()).as(invalid).isEqualTo(400);
            assertThat(result.getResponse().getHeader("Location")).isNull();
            assertThat(result.getRequest().getSession(false)).isNull();
        }
    }

    @Test void onlyExactHttpsAuthorizationGetIsExposed() throws Exception {
        for (String path : List.of("/oauth2/token", "/oauth2/jwks", "/oauth2/authorize/",
                "/oauth2/revoke", "/oauth2/introspect", "/.well-known/oauth-authorization-server",
                "/.well-known/openid-configuration", "/oauth2/par", "/oauth2/device_authorization")) {
            for (var method : List.of(request(path), post(path).secure(true))) {
                var result = mvc.perform(method).andExpect(status().isForbidden()).andReturn();
                assertThat(result.getRequest().getSession(false)).isNull();
            }
        }
        mvc.perform(post("/oauth2/authorize").secure(true)).andExpect(status().isForbidden());
        mvc.perform(get(URI.create("https://other.example" + VALID)).secure(true)
                .header("X-Forwarded-Host", "issuer.example")).andExpect(status().isForbidden());
        mvc.perform(get(URI.create("http://issuer.example" + VALID))
                .header("X-Forwarded-Proto", "https")).andExpect(status().isForbidden());
    }

    @Test void unrelatedAuthenticatedPrincipalCannotReachIssuance() throws Exception {
        // Emulate pre-existing foreign state. The repository itself refuses to create such a context.
        var session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(UsernamePasswordAuthenticationToken.authenticated("unrelated", null, List.of())));
        mvc.perform(request(VALID).session(session).with(request -> {
            request.setRequestedSessionId(session.getId());
            return request;
        })).andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"));
    }

    @Test void issuerMustBeAnExplicitHttpsOrigin() {
        for (String issuer : List.of("", "http://issuer.example", "https://user@issuer.example",
                "https://issuer.example/path", "https://issuer.example?x=1", "https://issuer.example#x",
                "https://issuer.example:99999")) {
            assertThatIllegalArgumentException().isThrownBy(() -> AuthorizationRequestPolicy.issuer(issuer));
        }
    }
}
