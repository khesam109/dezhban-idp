package com.khesam.server.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.InvalidCsrfTokenException;
import org.springframework.security.web.csrf.MissingCsrfTokenException;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.List;

import static com.khesam.server.config.SecurityLab.CHAIN;
import static com.khesam.server.config.SecurityLab.FAILURE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringJUnitWebConfig(SecurityLab.class)
class SecurityLabTest {
    private static final String NOTES = "/lab/api/notes";
    private static final SimpleGrantedAuthority WRITE = new SimpleGrantedAuthority("notes.write");

    private MockMvc mvc;

    @BeforeEach
    void connectSecurity(@Autowired WebApplicationContext context) {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    // 03.1  Filter selection and ordering
    @Test
    void inspectTheActualChains(@Autowired FilterChainProxy proxy) {
        var chains = proxy.getFilterChains();
        assertThat(chains).hasSize(3);
        for (var chain : chains) {
            var order = chain.getFilters().stream().map(filter -> filter.getClass().getSimpleName()).toList();
            System.out.println("Chain " + (chains.indexOf(chain) + 1) + " -> " + String.join(" -> ", order));
            // The relative order matters. Unrelated framework additions can sit between them.
            if (chain == chains.getLast()) {
                // The only chain without CSRF cannot serve any endpoint or allocate a form session.
                assertThat(order).doesNotContain(CsrfFilter.class.getSimpleName(), "LogoutFilter");
            } else {
                assertThat(order).containsSubsequence(SecurityContextHolderFilter.class.getSimpleName(),
                        CsrfFilter.class.getSimpleName(), AnonymousAuthenticationFilter.class.getSimpleName());
            }
            assertThat(order).containsSubsequence(SecurityContextHolderFilter.class.getSimpleName(),
                    AnonymousAuthenticationFilter.class.getSimpleName(),
                    ExceptionTranslationFilter.class.getSimpleName(), AuthorizationFilter.class.getSimpleName());
        }
    }

    // 03.2  An overlapping chain and the authorization rules inside it
    @Test
    void firstMatchingChainWinsEvenWhenItsFinalRuleDenies() throws Exception {
        mvc.perform(get(NOTES).with(httpBasic("reader", SecurityLab.PASSWORD)))
                .andExpect(request().attribute(CHAIN, "api"))
                .andExpect(status().isOk()).andExpect(content().string("Read reached MVC"));
        mvc.perform(get("/lab/api/unknown").with(user("admin").roles("ADMIN")))
                .andExpect(request().attribute(CHAIN, "api"))
                .andExpect(status().isForbidden()).andExpect(result -> assertThat(result.getHandler()).isNull());
        mvc.perform(get("/outside"))
                .andExpect(status().isForbidden())
                .andExpect(result -> assertThat(result.getRequest().getAttribute(CHAIN)).isNull());
    }

    @Test
    void basicAuthenticationIsScopedToThisRequest() throws Exception {
        var browser = new MockHttpSession();
        mvc.perform(get(NOTES).session(browser).with(httpBasic("reader", SecurityLab.PASSWORD)))
                .andExpect(status().isOk());
        // The existence of a session does not mean the filter persisted the principal in it.
        mvc.perform(get(NOTES).session(browser)).andExpect(status().isUnauthorized());
    }

    // 03.3  A token in a holder, an authenticated rule, and a persisted context
    @Test
    void anonymousTokenDoesNotSatisfyAuthenticated() throws Exception {
        mvc.perform(get("/lab/context"))
                .andExpect(content().string("AnonymousAuthenticationToken/anonymousUser/true"));
        mvc.perform(get("/lab/private")).andExpect(redirectedUrl("/lab/sign-in"));
    }

    @Test
    void holderIsClearedBetweenRequestsOnTheSameThread() throws Exception {
        mvc.perform(get("/lab/context").with(user("sam")))
                .andExpect(content().string("UsernamePasswordAuthenticationToken/sam/true"));
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        mvc.perform(get("/lab/context"))
                .andExpect(content().string("AnonymousAuthenticationToken/anonymousUser/true"));
    }

    @Test
    void onlyTheSessionWithTheSavedContextRestoresThePrincipal() throws Exception {
        // Model the persistence step of a successful login without claiming to verify credentials.
        var request = new MockHttpServletRequest();
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated("sam", null, List.of(WRITE)));
        new HttpSessionSecurityContextRepository().saveContext(context, request, new MockHttpServletResponse());
        var session = (MockHttpSession) request.getSession(false);
        assertThat(session).isNotNull();
        mvc.perform(get("/lab/private").session(session)).andExpect(status().isOk());
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        mvc.perform(get("/lab/private").session(new MockHttpSession()))
                .andExpect(status().is3xxRedirection());
    }

    // 03.4  Which component produced the response?
    @Test
    void sameMissingIdentityDifferentEntryPoints() throws Exception {
        mvc.perform(get(NOTES))
                .andExpect(request().attribute(CHAIN, "api"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"lab\", charset=\"UTF-8\""));
        mvc.perform(get("/lab/private"))
                .andExpect(request().attribute(CHAIN, "browser"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/lab/sign-in"));
        mvc.perform(get("/lab/sign-in")).andExpect(status().isOk());
    }

    @Test
    void onlyTheBrowserChainSavesTheOriginalRequest() throws Exception {
        var api = mvc.perform(get(NOTES)).andExpect(status().isUnauthorized()).andReturn();
        assertThat(api.getRequest().getSession(false)).isNull();

        var browser = mvc.perform(get("/lab/private")).andExpect(status().isFound()).andReturn();
        var saved = new HttpSessionRequestCache().getRequest(browser.getRequest(), browser.getResponse());
        assertThat(saved).isNotNull();
        assertThat(saved.getRedirectUrl()).contains("/lab/private");
    }

    @Test
    void badPasswordStopsBeforeAuthorization() throws Exception {
        mvc.perform(get(NOTES).with(httpBasic("reader", "wrong")))
                .andExpect(status().isUnauthorized())
                .andExpect(result -> assertThat(result.getRequest().getAttribute(CHAIN)).isNull());
    }

    @Test
    void roleAdminDoesNotImplyNotesRead() throws Exception {
        mvc.perform(get(NOTES).with(user("sam").roles("ADMIN")))
                .andExpect(request().attribute(CHAIN, "api"))
                .andExpect(status().isForbidden());
    }

    // 03.5  Use the actual masked token and its session, without replacing the repository.
    @Test
    void missingCsrfStopsBeforeAuthorizationEvenForAWriter() throws Exception {
        mvc.perform(post("/lab/write").with(user("sam").authorities(WRITE)))
                .andExpect(status().isForbidden())
                .andExpect(request().attribute(FAILURE, MissingCsrfTokenException.class))
                .andExpect(result -> assertThat(result.getRequest().getAttribute(CHAIN)).isNull())
                .andExpect(result -> assertThat(result.getHandler()).isNull());
    }

    @Test
    void validCsrfStillRequiresWriteAuthority() throws Exception {
        var token = mvc.perform(get("/lab/token")).andExpect(status().isOk()).andReturn();
        var session = (MockHttpSession) token.getRequest().getSession(false);
        var value = token.getResponse().getContentAsString();
        assertThat(value).isNotBlank();
        mvc.perform(post("/lab/write").session(session).param("_csrf", value).with(user("sam")))
                .andExpect(status().isForbidden())
                .andExpect(request().attribute(CHAIN, "browser"))
                .andExpect(request().attribute(FAILURE, AuthorizationDeniedException.class));
        mvc.perform(post("/lab/write").session(session).param("_csrf", value)
                        .with(user("sam").authorities(WRITE)))
                .andExpect(status().isOk()).andExpect(content().string("Write reached MVC"));
    }

    @Test
    void tokenFromAnotherBrowserIsRejected() throws Exception {
        var first = mvc.perform(get("/lab/token")).andReturn();
        var second = mvc.perform(get("/lab/token")).andReturn();
        mvc.perform(post("/lab/write").session((MockHttpSession) second.getRequest().getSession(false))
                        .param("_csrf", first.getResponse().getContentAsString()).with(user("sam").authorities(WRITE)))
                .andExpect(status().isForbidden())
                .andExpect(request().attribute(FAILURE, InvalidCsrfTokenException.class))
                .andExpect(result -> assertThat(result.getRequest().getAttribute(CHAIN)).isNull());
    }
}
