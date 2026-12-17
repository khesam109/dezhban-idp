package com.khesam.server.config;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.io.IOException;
import java.util.UUID;

/** Imported only by the lab. Include the real production fallback as the last chain. */
@TestConfiguration(proxyBeanMethods = false)
@EnableWebMvc
@EnableWebSecurity
@Import({SecurityConfiguration.class, LabController.class})
class SecurityLab {

    static final String CHAIN = "lab.chain";
    static final String FAILURE = "lab.failure";
    static final String PASSWORD = UUID.randomUUID().toString();

    @Bean
    UserDetailsService labUsers() {
        var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        return new InMemoryUserDetailsManager(User.withUsername("reader")
                .password(encoder.encode(PASSWORD))
                .authorities("notes.read")
                .build());
    }

    @Bean
    @Order(1)
    SecurityFilterChain labApi(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/lab/api/**")
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(cache -> cache.requestCache(new NullRequestCache()))
                .httpBasic(basic -> basic.realmName("lab"))
                .authorizeHttpRequests(rules -> rules
                        .requestMatchers("/lab/api/notes").hasAuthority("notes.read")
                        .anyRequest().denyAll())
                .addFilterBefore(new ChainMarker("api"), AuthorizationFilter.class)
                .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain labBrowser(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/lab/**")
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/lab/sign-in"))
                        .accessDeniedHandler((request, response, denied) -> {
                            // Inspect the failure in the test, never echo it to a client.
                            request.setAttribute(FAILURE, denied.getClass());
                            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                        }))
                .authorizeHttpRequests(rules -> rules
                        .requestMatchers("/lab/sign-in", "/lab/context", "/lab/token").permitAll()
                        .requestMatchers("/lab/private").authenticated()
                        .requestMatchers("/lab/write").hasAuthority("notes.write")
                        .anyRequest().denyAll())
                .addFilterBefore(new ChainMarker("browser"), AuthorizationFilter.class)
                .build();
    }

    // A Filter bean could also be registered by the servlet container outside
    // the selected chain. This marker belongs to its security chain only.
    private record ChainMarker(String name) implements Filter {
        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain next)
                throws IOException, ServletException {
            request.setAttribute(CHAIN, name);
            next.doFilter(request, response);
        }
    }
}
