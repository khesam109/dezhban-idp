package com.khesam.resourceserverlab.config;

import com.khesam.resourceserverlab.security.BearerFailureHandler;
import com.khesam.resourceserverlab.security.DpopFilter;
import com.khesam.resourceserverlab.security.DezhbanOpaqueTokenIntrospector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationEntryPointFailureHandler;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.web.client.RestClient;

import java.net.http.HttpClient;
import java.time.Clock;
import java.util.Collections;

import static org.springframework.http.HttpMethod.*;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(BankingApiProperties.class)
@EnableMethodSecurity
class ResourceServerSecurityConfiguration {
    @Bean(destroyMethod = "close")
    HttpClient introspectionTransport(BankingApiProperties api, SslBundles bundles) {
        // Dedicated trust bundle, no cookie handler and no redirects to another credential recipient.
        return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .sslContext(bundles.getBundle("dezhban").createSslContext())
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(api.connectTimeout()).build();
    }

    @Bean DezhbanOpaqueTokenIntrospector introspector(HttpClient transport, BankingApiProperties api) {
        var factory = new JdkClientHttpRequestFactory(transport);
        factory.setReadTimeout(api.responseTimeout());
        var client = RestClient.builder().requestFactory(factory).build();
        return new DezhbanOpaqueTokenIntrospector(api, client, Clock.systemUTC());
    }

    @Bean SecurityFilterChain api(HttpSecurity http, DezhbanOpaqueTokenIntrospector introspector,
                                 @Value("${banking.dpop-origin:}") String origin,
                                 @Value("${server.ssl.enabled:false}") boolean https) throws Exception {
        if (!https) throw new IllegalStateException("The banking lab requires direct HTTPS");
        var entryPoint = new BearerFailureHandler();
        var bearer = new BearerTokenAuthenticationConverter();

        return http
                // This chain only accepts an explicit Authorization header. No ambient cookie
                // credentials or browser login use these endpoints.
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
                .authorizeHttpRequests(a -> a
                        .requestMatchers(GET, "/api/accounts").hasAuthority("SCOPE_accounts.read")
                        .requestMatchers(GET, "/api/transactions").hasAuthority("SCOPE_transactions.read")
                        .requestMatchers(POST, "/api/transfers").authenticated()
                        .anyRequest().denyAll())
                .addFilterBefore(new DpopFilter(origin, introspector), BearerTokenAuthenticationFilter.class)
                .oauth2ResourceServer(resource -> resource
                        .authenticationConverter(request -> {
                            // All three lab operations have empty inputs. Refuse ambiguous credential
                            // transports before submitting anything to the authorization server.
                            var headers = Collections.list(request.getHeaders("Authorization"));
                            if (!request.isSecure() || request.getQueryString() != null || request.getContentLengthLong() > 0
                                    || request.getHeader("Transfer-Encoding") != null || headers.size() > 1
                                    || (!headers.isEmpty() && headers.getFirst().contains(",")))
                                throw new OAuth2AuthenticationException(BearerTokenErrors.invalidRequest("Invalid request"));
                            return bearer.convert(request);
                        })
                        .opaqueToken(o -> o.introspector(introspector))
                        .authenticationEntryPoint(entryPoint)
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override public <O extends BearerTokenAuthenticationFilter> O postProcess(O filter) {
                                // Spring normally rethrows service exceptions before the entry point.
                                // Deliver them to our 503 handler without changing invalid-token handling.
                                var handler = new AuthenticationEntryPointFailureHandler(entryPoint);
                                handler.setRethrowAuthenticationServiceException(false);
                                filter.setAuthenticationFailureHandler(handler);
                                return filter;
                            }
                        }))
                .build();
    }
}
