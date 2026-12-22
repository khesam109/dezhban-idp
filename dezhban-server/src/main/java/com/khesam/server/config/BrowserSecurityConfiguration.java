package com.khesam.server.config;

import com.khesam.authentication.api.SessionResults;
import com.khesam.authentication.security.hardware.HardwareAuthentication;
import com.khesam.authentication.security.hardware.HardwareAuthenticationProvider;
import com.khesam.authentication.security.webauthn.DeviceAuthenticationProvider;
import com.khesam.authentication.security.PasswordAuthenticationProvider;
import com.khesam.server.security.browser.*;
import com.khesam.server.web.LoginController;
import org.apache.catalina.session.StandardManager;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.tomcat.TomcatContextCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(BrowserPolicy.class)
class BrowserSecurityConfiguration {
    @Bean
    TomcatContextCustomizer boundedSessions(BrowserPolicy policy) {
        return context -> {
            var manager = new StandardManager();
            manager.setPathname(null);
            manager.setMaxActiveSessions(policy.maxSessions());
            context.setManager(manager);
        };
    }

    @Bean
    BrowserSecurityContextRepository browserContexts() { return new BrowserSecurityContextRepository(); }

    @Bean
    HttpSessionCsrfTokenRepository browserCsrf() { return new HttpSessionCsrfTokenRepository(); }

    @Bean
    @Order(10)
    SecurityFilterChain browserSecurity(HttpSecurity http, LoginFlowStore flows, BrowserPolicy policy, Clock clock,
            SessionEvidenceGuard guard, SessionResults results, PasswordAuthenticationProvider provider,
            BrowserSecurityContextRepository contexts, LoginController pages, HttpSessionCsrfTokenRepository csrf,
            ObjectProvider<HardwareAuthenticationProvider> tokens,
            ObjectProvider<DeviceAuthenticationProvider> devices, org.springframework.core.env.Environment environment) throws Exception {
        boolean enrollment = environment.matchesProfiles("enrollment & !migrate");
        var throttle = new BrowserThrottle(clock);
        var completion = new BrowserLoginCompletion(guard, results, clock, policy, csrf);

        // Explicit wiring keeps the proof, rotation, CSRF renewal, context save and audit in order.
        // A bare UsernamePasswordAuthenticationFilter has no fixation strategy by default.
        var password = new UsernamePasswordAuthenticationFilter(new ProviderManager(provider));
        password.setAuthenticationDetailsSource(completion::details);
        password.setSessionAuthenticationStrategy(completion::rotate);
        password.setSecurityContextRepository(contexts);
        password.setAuthenticationSuccessHandler(completion::complete);
        password.setAuthenticationFailureHandler((request, response, failure) -> {
            if (failure instanceof BadCredentialsException) {
                response.setStatus(401);
                pages.retry(request, response, completion.reference(request));
            } else {
                response.setStatus(503);
            }
        });

        var deviceProvider = devices.getIfAvailable();
        if (deviceProvider != null) {
            var device = new DeviceLoginFilter(new ProviderManager(deviceProvider));
            device.setAuthenticationDetailsSource(completion::details);
            device.setSessionAuthenticationStrategy(completion::rotate);
            device.setSecurityContextRepository(contexts);
            device.setAuthenticationSuccessHandler(completion::complete);
            device.setAuthenticationFailureHandler((request, response, failure) ->
                    response.setStatus(failure instanceof BadCredentialsException ? 401 : 503));
            http.addFilterAt(device, UsernamePasswordAuthenticationFilter.class);
        }

        var hardwareProvider = tokens.getIfAvailable();
        if (hardwareProvider != null) {
            var hardware = new HardwareLoginFilter(new ProviderManager(hardwareProvider));
            hardware.setAuthenticationDetailsSource(completion::details);
            hardware.setSessionAuthenticationStrategy(completion::rotate);
            hardware.setSecurityContextRepository(contexts);
            hardware.setAuthenticationSuccessHandler(completion::complete);
            hardware.setAuthenticationFailureHandler((request, response, failure) ->
                    response.setStatus(failure instanceof BadCredentialsException ? 401 : 503));
            http.addFilterAt(hardware, UsernamePasswordAuthenticationFilter.class);
        }

        return http.securityMatcher("/sokan/**", "/webauthn/**", "/login", "/account", "/logout", "/enroll", "/enroll/password")
                .securityContext(c -> c.requireExplicitSave(true).securityContextRepository(contexts))
                .sessionManagement(m -> m.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .csrf(c -> c.csrfTokenRepository(csrf))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .exceptionHandling(e -> e.authenticationEntryPoint((request, response, denied) -> {
                    response.setStatus(303);
                    response.setHeader("Location", request.getContextPath() +
                            (request.getRequestURI().endsWith("/sokan/account") ? "/sokan/login" : "/login"));
                }))
                .logout(l -> l.logoutRequestMatcher(PathPatternRequestMatcher.withDefaults()
                        .matcher(HttpMethod.POST, "/logout"))
                        .deleteCookies("__Host-DEZHBAN")
                        .logoutSuccessHandler((request, response, auth) -> {
                            response.setStatus(303);
                            response.setHeader("Location", request.getContextPath() +
                                    (auth instanceof HardwareAuthentication ? "/sokan/login" : "/login"));
                        }))
                // These are chain-local filters, never servlet Filter beans registered a second time.
                .addFilterBefore(new BrowserEntryFilter(policy, throttle, guard, enrollment, deviceProvider != null,
                        hardwareProvider != null, clock), CsrfFilter.class)
                .addFilterBefore(new LoginAdmissionFilter(flows, completion, throttle, policy),
                        UsernamePasswordAuthenticationFilter.class)
                .addFilter(password)
                .authorizeHttpRequests(rules -> rules
                        .requestMatchers(HttpMethod.GET, "/login", "/sokan/login").permitAll()
                        .requestMatchers(HttpMethod.POST, "/sokan/challenge").anonymous()
                        .requestMatchers(HttpMethod.GET, "/sokan/account").hasAuthority(HardwareAuthentication.FACTOR)
                        .requestMatchers("/enroll", "/enroll/password").anonymous()
                        .requestMatchers(HttpMethod.GET, "/account").authenticated()
                        .requestMatchers(HttpMethod.POST, "/webauthn/options").anonymous()
                        .requestMatchers(HttpMethod.POST, "/webauthn/register", "/webauthn/verify",
                                "/webauthn/confirm", "/webauthn/revoke").authenticated()
                        .anyRequest().denyAll())
                .build();
    }
}
