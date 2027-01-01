package com.khesam;

import jakarta.persistence.EntityManagerFactory;
import jakarta.servlet.ServletContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.mock.web.MockHttpSession;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1",
        "spring.datasource.url=jdbc:h2:mem:runtime",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=none",
        "spring.datasource.hikari.connection-init-sql=",
        "spring.profiles.active=test"
})
@AutoConfigureMockMvc
class SecurityBaselineTest {

    @Test
    void runtimeHasPersistenceButNoDefaultAccountOrMigration(@Autowired ApplicationContext context) {
        assertThat(context.getBeansOfType(UserDetailsService.class)).isEmpty();
        assertThat(context.containsBean("liquibase")).isFalse();
        assertThat(context.getBean(EntityManagerFactory.class).isOpen()).isTrue();
    }

    @Test
    void onlyEligibleFormsAllocateAndRequireCsrfBeforeFlowValidation(@Autowired MockMvc mvc) throws Exception {
        var rejected = mvc.perform(post("/unknown").secure(true)).andExpect(status().isForbidden()).andReturn();
        assertThat(rejected.getRequest().getSession(false)).isNull();
        var page = mvc.perform(get("/login").secure(true)).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store")).andReturn();
        assertThat(page.getResponse().getContentAsString()).contains("name=\"_csrf\"", "name=\"flow\"")
                .doesNotContain("{{");
        var session = (MockHttpSession) page.getRequest().getSession(false);
        String body = "flow=unknown&username=example&password=example";
        var submit = post("/login").secure(true).session(session).with(request -> {
            request.setRequestedSessionId(session.getId());
            request.setRequestedSessionIdValid(true);
            return request;
        }).contentType("application/x-www-form-urlencoded").content(body);
        mvc.perform(submit).andExpect(status().isForbidden());
        var token = (org.springframework.security.web.csrf.CsrfToken) page.getRequest().getAttribute("_csrf");
        mvc.perform(submit.content(body + "&_csrf=" + token.getToken())).andExpect(status().isConflict());
        mvc.perform(submit.content(body + "&_csrf=" + token.getToken() + "&flow=duplicate"))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/logout").secure(true)).andExpect(status().isForbidden());
    }

    @Test
    void enrollmentAndHardwareAreClosedWithoutExplicitConfiguration(@Autowired MockMvc mvc) throws Exception {
        for (String path : java.util.List.of("/enroll", "/enroll/password", "/internal/mobile-enrollments",
                "/sokan/login", "/sokan/challenge", "/sokan/account")) {
            for (var method : java.util.List.of(get(path), post(path))) {
                var response = mvc.perform(method.secure(true)).andExpect(status().isForbidden()).andReturn();
                assertThat(response.getRequest().getSession(false)).isNull();
            }
        }
    }

    @Test
    void clientRegistrationDoesNotEnableProtocolEndpoints(@Autowired MockMvc mvc) throws Exception {
        for (String endpoint : java.util.List.of("/oauth2/authorize", "/oauth2/token", "/oauth2/revoke",
                "/native/prepare", "/native/attest", "/native/challenge", "/native/confirm",
                "/oauth2/introspect", "/.well-known/oauth-authorization-server",
                "/authorization/login", "/authorization/cancel", "/authorization/result")) {
            for (var method : java.util.List.of(get(endpoint), post(endpoint))) {
                var response = mvc.perform(method.secure(true)).andExpect(status().isForbidden()).andReturn();
                assertThat(response.getRequest().getSession(false)).isNull();
            }
        }
    }

    @Test
    void operationsAreOptIn(@Autowired ApplicationContext context, @Autowired MockMvc mvc) throws Exception {
        assertThat(context.containsBean("oracleSampler")).isFalse();
        assertThat(context.containsBean("securityMetrics")).isFalse();
        assertThat(context.containsBean("prometheusMeterRegistry")).isFalse();
        assertThat(context.getEnvironment().getProperty("local.management.port")).isNull();
        for (String endpoint : java.util.List.of("/actuator", "/actuator/health", "/actuator/health/liveness",
                "/actuator/health/readiness", "/actuator/prometheus", "/actuator/env", "/livez", "/readyz")) {
            var response = mvc.perform(get(endpoint).secure(true)).andExpect(status().isForbidden()).andReturn();
            assertThat(response.getRequest().getSession(false)).isNull();
        }
    }

    @Test
    void cleartextRequestsCannotStartALoginFlow(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(get("/login")).andExpect(status().isForbidden());
    }

    @Test
    void evenAnAuthenticatedAdminNeedsAnExplicitRule(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(get("/admin").with(user("test").roles("ADMIN")))
                .andExpect(status().isForbidden());
    }

    @Test
    void embeddedContainerDelegatesToScopedBrowserAndFallbackChains(
            @Autowired ServletContext servlet, @Autowired ApplicationContext context,
            @LocalServerPort int port) throws Exception {
        assertThat(servlet.getFilterRegistration("springSecurityFilterChain")).isNotNull();
        assertThat(context.getBeansOfType(SecurityFilterChain.class)).containsOnlyKeys("browserSecurity", "applicationSecurity");
        // Use the real servlet container. MockMvc installs the security proxy directly.
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/lab/context")).build();
        var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(response.headers().allValues("Location")).isEmpty();
        assertThat(response.headers().allValues("WWW-Authenticate")).isEmpty();
    }

    @Test
    void cleartextLogoutIsForbiddenEvenWithValidCsrf(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(post("/logout").with(csrf()))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"));
    }
}
