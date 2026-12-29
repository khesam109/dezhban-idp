package com.khesam.server.security.browser;

import com.khesam.DezhbanApplication;
import com.khesam.access.api.RoleChanges;
import com.khesam.access.api.RoleChanges.*;
import com.khesam.authentication.api.HardwareTokens.Format;
import com.khesam.authentication.api.Passwords;
import com.khesam.authentication.application.HardwareProvisioner;
import com.khesam.clients.api.ClientCategory;
import com.khesam.identity.api.*;
import com.khesam.server.application.RoleDelegation;
import com.khesam.server.security.admin.ControlIntrospector;
import com.khesam.server.security.authorization.TokenActivity;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.PlatformTransactionManager;

import javax.net.ssl.SSLContext;
import java.net.http.*;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.*;

import static com.khesam.server.security.browser.AuthorizationFixture.destination;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.Mockito.*;

class OracleRoleDelegationIT extends HttpsSupportLab {
    private String manager;

    private String input(AccountView account, String role, String assignment) {
        return "subject=" + account.subject() + "&command=" + UUID.randomUUID() + "&version=" + account.version()
                + "&role=" + role + (assignment == null ? "&action=GRANT&reason=ACCESS_APPROVED"
                : "&action=REVOKE&reason=ACCESS_REMOVED&assignment=" + assignment);
    }

    private HttpResponse<String> changeRole(String body, int expected) throws Exception {
        var result = send("roles", manager, body);
        assertThat(result.statusCode()).isEqualTo(expected);
        return result;
    }

    private String assignment(AccountView account) throws Exception {
        var result = send("lookup", reader, "subject=" + account.subject());
        assertThat(result.headers().firstValue("X-Account-Version")).contains(Long.toString(account.version()));
        var roles = JSON.readTree(result.body()).get("roles");
        return roles.isEmpty() ? null : roles.get(0).get("assignmentId").asString();
    }

    private AccountView active(String name) {
        var initial = mobile(name);
        return accounts.activate(initial.id(), initial.version());
    }

    private AccountView latest(AccountView account) {
        return accounts.findById(account.id()).orElseThrow();
    }

    private String operation(String name) throws Exception {
        return new ClassPathResource("access/operations/" + name + "-mobile-role.sql").getContentAsString(UTF_8);
    }

    private void publish(String role, String mode) throws Exception {
        var jdbc = new NamedParameterJdbcTemplate(owner);
        var lock = operation("lock");
        var withdraw = operation("withdraw");
        var approve = operation("approve");
        var transaction = new TransactionTemplate(new JdbcTransactionManager(owner.getDataSource()));
        transaction.executeWithoutResult(status -> {
            var id = jdbc.queryForMap(lock, Map.of("roleCode", role)).get("ID");
            if (mode.equals("REVOKE_ONLY"))
                assertThat(jdbc.update(withdraw, Map.of("roleId", id, "approvedVersion", 0, "policyMode", "MANAGE"))).isOne();
            assertThat(jdbc.update(approve, Map.of("roleCode", role, "reviewer", "lab-reviewer",
                    "approvedVersion", 0, "policyMode", mode))).isOne();
        });
    }

    private void lifecycle(ApplicationContext app, long operator, String operatorRole) throws Exception {
        String username = name();
        var user = active(username);
        app.getBean(Passwords.class).enroll(user.id(), user.version(), PASSWORD);
        var client = new AuthorizationFixture(owner, user.id(), ClientCategory.FIRST_PARTY_MOBILE);
        var tokens = app.getBean(TokenActivity.class);
        try (var customer = new Browser()) {
            var login = customer.send("/login", form(client.open(customer), username, PASSWORD));
            var first = code(customer.send(destination(login, "result"), null));
            var jwt = JSON.readTree(postToken(exchange(client, first), null).body()).get("access_token").asString();
            assertThat(tokens.inspect(jwt, "urn:test:api")).isPresent();
            var unused = code(customer.send(destination(customer.send(client.request(), null), "result"), null));
            var current = latest(user);
            var original = assignment(current);
            assertThat(original).isNotNull();
            var revoke = input(current, client.role, original);
            assertThat(send("roles", reader, revoke).statusCode()).isEqualTo(401);
            assertThat(send("roles", writer, revoke).statusCode()).isEqualTo(401);
            changeRole(revoke + "&actor=untrusted", 400);
            changeRole(revoke, 403); // No policy yet.
            assertThatThrownBy(() -> owner.update(sql("admin/approve-role"), operatorRole))
                    .isInstanceOf(DataAccessException.class);
            publish(client.role, "MANAGE");
            changeRole(input(current, client.role, original), 403); // Unverified Sokan profile.
            assertThat(owner.update(sql("admin/verify-operator"), operator)).isOne();
            var samePerson = active(owner.queryForObject(sql("admin/operator-id"), String.class, operator));
            changeRole(input(samePerson, client.role, null), 403);
            changeRole(input(current, operatorRole, null), 403);
            changeRole(input(mobile(name()), client.role, null), 409);
            changeRole(input(accounts.findById(operator).orElseThrow(), client.role, null), 404);
            assertThat(latest(user)).isEqualTo(current);

            var request = input(current, client.role, original);
            var removed = changeRole(request, 200);
            var id = removed.headers().firstValue("X-Request-Id").orElseThrow();
            assertThat(owner.queryForMap(sql("admin/role-change"), id))
                    .containsEntry("OUTCOME", "APPLIED").containsEntry("CLIENT_ID", roleClient)
                    .containsEntry("MODE_CODE", "MANAGE").containsEntry("ACTION_CODE", "REVOKE");
            var without = latest(user);
            assertThat(without.version()).isEqualTo(current.version() + 1);
            assertThat(assignment(without)).isNull();
            assertThat(tokens.inspect(jwt, "urn:test:api")).isEmpty();
            changeRole(request.replace("ACCESS_REMOVED", "SECURITY_REVIEW"), 409);
            changeRole(revoke, 403); // A historical refusal stays refused after policy changes.
            rollback(app, without, client.role);

            var grant = input(without, client.role, null);
            var applied = changeRole(grant, 200);
            var restored = latest(user);
            assertThat(restored.notBefore()).isAfter(without.notBefore());
            var replacement = assignment(restored);
            assertThat(replacement).isNotNull().isNotEqualTo(original);
            assertThat(JSON.readTree(applied.body()).get("assignment").asString()).isEqualTo(replacement);
            assertThat(changeRole(request, 200).body()).isEqualTo(removed.body());
            changeRole(input(restored, client.role, original), 409);
            changeRole(input(restored, client.role, null), 409);
            assertThat(tokens.inspect(jwt, "urn:test:api")).isEmpty();
            assertThat(postToken(exchange(client, unused), null).body()).contains("invalid_grant");
            assertThat(customer.send("/account", null).statusCode()).isEqualTo(303);
            var page = customer.send("/login", null);
            assertThat(customer.send("/login", form(page, username, PASSWORD)).statusCode()).isEqualTo(303);
            assertThat(customer.send("/account", null).statusCode()).isEqualTo(200);

            change(command(restored, true), 200);
            var held = latest(user);
            changeRole(input(held, client.role, replacement), 409);
            change(command(held, false), 200);
            race(latest(user), client.role, replacement);
            replacement = assignment(latest(user));
            publish(client.role, "REVOKE_ONLY");
            changeRole(input(active(name()), client.role, null), 403);
            var other = active(name());
            var stale = new AuthorizationFixture(owner, other.id(), ClientCategory.FIRST_PARTY_MOBILE);
            publish(stale.role, "MANAGE");
            assertThat(owner.update(sql("admin/advance-role"), stale.role)).isOne();
            changeRole(input(other, stale.role, assignment(other)), 403);
            client.loseRole();
            changeRole(input(latest(user), client.role, replacement), 200);
            changeRole(input(latest(user), client.role, null), 403);
        }
    }

    private void race(AccountView target, String role, String previous) throws Exception {
        String request = input(target, role, previous);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> send("roles", manager, request));
            var second = pool.submit(() -> send("roles", manager, input(target, role, previous)));
            assertThat(List.of(first.get().statusCode(), second.get().statusCode())).containsExactlyInAnyOrder(200, 409);
        }
        var removed = latest(target);
        assertThat(removed.version()).isEqualTo(target.version() + 1);
        var grant = changeRole(input(removed, role, null), 200);
        assertThat(grant.body()).isNotBlank();
    }

    private void rollback(ApplicationContext app, AccountView target, String role) throws Exception {
        var activity = app.getBean(TokenActivity.class);
        var principal = new ControlIntrospector(activity, app.getBean(RegisteredClientRepository.class),
                roleClient, RoleChanges.SCOPE).introspect(manager);
        var changes = mock(RoleChanges.class, delegatesTo(app.getBean(RoleChanges.class)));
        doThrow(new IllegalStateException("audit unavailable")).when(changes).record(any(), any(), any(), any(), any());
        var service = new RoleDelegation(accounts, changes, activity, app.getBean(PlatformTransactionManager.class));
        try {
            SecurityContextHolder.getContext().setAuthentication(
                    UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
            var grant = new Command(UUID.randomUUID(), target.subject(), target.version(), role,
                    Action.GRANT, Reason.ACCESS_APPROVED, null);
            assertThatThrownBy(() -> service.execute(grant)).hasMessage("audit unavailable");
            assertThat(latest(target)).isEqualTo(target);
            assertThat(assignment(target)).isNull();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test void delegationChecksIdentityPolicyHistoryAndCutoffs() throws Exception {
        assertThat(url).startsWith("jdbc:oracle:thin:");
        format = Format.RAW_RSA;
        adminClient = "support-" + UUID.randomUUID();
        controlClient = "control-" + UUID.randomUUID();
        roleClient = "roles-" + UUID.randomUUID();
        certificate();
        company = new TestCompanyToken();
        Files.write(temp.resolve("root.der"), company.root.getEncoded());
        port = freePort();
        base = "https://127.0.0.1:" + port;
        var original = SSLContext.getDefault();
        var validator = validator();
        SSLContext.setDefault(tls);
        try (var migration = new SpringApplicationBuilder(DezhbanApplication.class)
                .run("--spring.profiles.active=migrate", "--spring.datasource.url=" + url);
             var operator = start(true); var app = start(false); var browser = new Browser();
             var client = HttpClient.newBuilder().sslContext(tls).build()) {
            http = client;
            owner = migration.getBean(JdbcTemplate.class);
            accounts = app.getBean(Accounts.class);
            provisioner = operator.getBean(HardwareProvisioner.class);
            var runtime = app.getBean(JdbcTemplate.class);
            assertThat(runtime.queryForList(sql("admin/role-privileges"), String.class))
                    .containsExactlyInAnyOrder("ADMIN_ROLE_CHANGE:INSERT", "ADMIN_ROLE_CHANGE_RESULT:SELECT",
                            "CHANGE_MOBILE_ROLE:EXECUTE", "USER_ROLE_ASSIGNMENT:SELECT");
            assertThatThrownBy(() -> app.getBean(RoleDelegation.class).execute(new Command(
                    UUID.randomUUID(), UUID.randomUUID(), 1, "TEST", Action.GRANT, Reason.ACCESS_APPROVED, null)))
                    .isInstanceOf(AuthenticationException.class);
            var actor = UUID.randomUUID();
            long user = operator(actor, company.token, company.leaf);
            var read = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, adminClient,
                    AuthorizationFixture.Support.READ);
            var write = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, controlClient,
                    AuthorizationFixture.Support.CONTROL);
            reader = authorize(browser, read, company.token, company.leaf);
            writer = authorize(browser, write, null, null);
            var manage = new AuthorizationFixture(owner, user, ClientCategory.SOKAN, secret, roleClient,
                    AuthorizationFixture.Support.ROLES);
            manager = authorize(browser, manage, null, null);
            lifecycle(app, user, manage.role);
            manage.loseRole();
            changeRole(input(active(name()), "TEST", null), 401);
            var guard = new ClassPathResource("db/changelog/access/017c-role-change/rollback/guard.sql");
            assertThatThrownBy(() -> owner.execute(guard.getContentAsString(UTF_8)))
                    .isInstanceOf(DataAccessException.class).hasStackTraceContaining("ORA-20172");
        } finally {
            SSLContext.setDefault(original);
            validator.stop(0);
        }
    }
}
