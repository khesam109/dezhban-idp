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
    void anonymousRequestsCannotStartALoginFlow(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(get("/login")).andExpect(status().isForbidden());
    }

    @Test
    void evenAnAuthenticatedAdminNeedsAnExplicitRule(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(get("/admin").with(user("test").roles("ADMIN")))
                .andExpect(status().isForbidden());
    }

    @Test
    void embeddedContainerDelegatesToTheSingleProductionChain(
            @Autowired ServletContext servlet, @Autowired ApplicationContext context,
            @LocalServerPort int port) throws Exception {
        assertThat(servlet.getFilterRegistration("springSecurityFilterChain")).isNotNull();
        assertThat(context.getBeansOfType(SecurityFilterChain.class)).containsOnlyKeys("applicationSecurity");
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
    void evenAValidCsrfTokenCannotExposeLogout(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(post("/logout").with(user("sam")).with(csrf()))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Location"));
    }
}
