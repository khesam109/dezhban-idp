package com.khesam;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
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
}
