# Phase 03 · Spring Security on the servlet stack

**Start with a puzzle.** A writer submits a POST without a CSRF token. A reader submits the same POST with a valid token. Both requests return 403. Which one reached authorization? Which one reached Spring MVC? In this phase you will answer those questions with a debugger and a repeatable pair of tests.

The [production chain](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L20) denies every application route. The [lab](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLab.java) adds two chains and a [controller](../../dezhban-server/src/test/java/com/khesam/server/config/LabController.java) only to a separate test context. You need no Oracle service, passwords, database changes or running application to work through this guide.

## Run the lessons

From the repository root with Java 25 and Maven 3.9.x, run the focused suite. The quotes keep the shell from expanding test selectors. Maven builds upstream modules as well, so the final option allows those modules to have no matching tests.

```sh
mvn -pl dezhban-server -am test \
  -Dtest='SecurityBaselineTest,SecurityLabTest' \
  -Dsurefire.failIfNoSpecifiedTests=false
```

Look for **5 baseline and 13 lab tests** in the server module. If a method selector returns zero tests, check the spelling. The server reports are under `dezhban-server/target/surefire-reports`. To isolate the puzzle, replace the selector with `-Dtest='SecurityLabTest#missingCsrfStopsBeforeAuthorizationEvenForAWriter+validCsrfStillRequiresWriteAuthority'`. Or open [SecurityLabTest](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java) in your IDE and debug one method at a time. Attach Maven sources for the managed dependency versions. The linked upstream chapters and code are pinned to **Spring Security 7.2.0**, Spring Framework **7.1.0** and Boot **4.2.0**.

| Lesson | Question to answer | Experiment |
|---|---|---|
| [03.1 · Servlet filters](../security/01-servlet-filters.md) | How does an HTTP request reach Spring Security? | [Real container](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L58) and [actual filter order](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L55) |
| [03.2 · Matching](../security/02-chain-selection.md) | Which chain and which rule win? | [Overlapping patterns](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L70) |
| [03.3 · Context](../security/03-security-context.md) | Why can anonymous authentication return true? | [Anonymous token](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L93), [thread cleanup](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L100) and [saved context](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L109) |
| [03.4 · Decisions](../security/04-decisions.md) | Why do similar requests get 302, 401 or 403? | [Entry points](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L125), [request cache](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L138) and [invalid credentials](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L149) |
| [03.5 · CSRF](../security/05-csrf.md) | Which component rejected my POST? | [Missing](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L164), [valid](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L173) and [foreign token](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L188) |

## Rebuild the lab yourself

Use the tests as an executable specification in a separate learning checkout. Keep the production fallback intact. Work through one row at a time and predict the result before stepping through the framework.

| Add in test sources | Check your understanding |
|---|---|
| An isolated web context with the production fallback and a mapped controller | Why can a mapped handler still return 403 without running? |
| The browser chain and its public context endpoint | Put a breakpoint in the controller and explain the anonymous principal. |
| The more specific API chain, reader and markers | Predict what changes if the browser chain wins first. Check the marker and challenge header. |
| Session save and request cache probes | Identify which session attribute represents the user and which remembers a destination. |
| A token endpoint and a protected POST | Hold the session and token constant while changing only the authority. Then hold the authority constant and change only the session. |

Use the finished tests to check each prediction. Keep breakpoints away from real user data. Do not copy test accounts or diagnostic endpoints into the running application.

## Read the evidence correctly

| Execution path | What is real | What is supplied by the test |
|---|---|---|
| [Embedded Boot test](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L58) | Loopback HTTP, embedded servlet container, Boot's registration, production filters | Test datasource configuration, no Oracle business operations |
| [Lab with HTTP Basic](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L70) | Basic header parsing, credential check, context, authorities and MVC | A disposable in-memory reader and a generated test password |
| [MockMvc with user()](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L156) | Filter chain and authorization rules | A principal and authorities. No password check. |
| [Session exercise](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L109) | Spring's repository save and load, holder cleanup | An already authenticated principal saved by the test |
| [CSRF exercise](../../dezhban-server/src/test/java/com/khesam/server/config/SecurityLabTest.java#L173) | Deferred CSRF token creation, masking, session binding, validation and access rules | A simulated caller and an in-memory servlet session |

The test user is unrelated to the Phase 02 identity module. The [Boot entry point](../../dezhban-server/src/main/java/com/khesam/DezhbanApplication.java) still excludes generated user details. The lab's Basic scheme is an instrument for observing a real filter with a short call path. The eventual mobile OAuth client will use the system browser and PKCE. It will never send the user's password in an OAuth client authentication header.

## What changed in the running server?

- [An unscoped last chain](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L21) denies unmatched routes, even for an authenticated administrator. [Regression test](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L52).
- [No saved request or login challenge](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L29) for the fallback. No user can complete login yet, so saving arbitrary locations would consume session state without a continuation. A denied anonymous GET returns an empty 403 without a login redirect, cookie or authentication challenge in the [real HTTP check](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L58). CSRF handling can still create session state.
- [Logout is disabled](../../dezhban-server/src/main/java/com/khesam/server/config/SecurityConfiguration.java#L28) until Phase 06 owns that lifecycle. A filter may finish a request before the final authorization rule. [A POST with valid CSRF](../../dezhban-server/src/test/java/com/khesam/SecurityBaselineTest.java#L74) ensures the denial is not merely a missing token.
- The lab, mock users, marker filter and demonstration routes live in test sources. Starting the executable JAR and visiting `/lab/context` must produce 403. The lab's 200 response is available only through the test context.

## Where the next phases connect

| Phase | Question to carry forward |
|---|---|
| 04–05 · Credentials | Which provider verifies a credential and creates a trusted Authentication? |
| 06 · Sessions | Which repository persists the context, when is the session ID rotated, and which original request is safe to resume? |
| 06A · Enrollment | How can a restricted browser attempt set a credential without gaining a fully authenticated session? |
| 07–08 · WebAuthn and hardware | How do verified factor, identity and account population travel together? |
| 09–11 · Delegation and SAS | Which protocol chain handles the request, and where must client-specific authentication evidence be enforced before a code is issued? |

Read [Spring Security's servlet architecture](https://github.com/spring-projects/spring-security/blob/7.2.0/docs/modules/ROOT/pages/servlet/architecture.adoc) alongside these lessons. The chapter links go to the project's versioned reference manual sources. GitHub displays the AsciiDoc. The official hosted [Spring Security reference](https://docs.spring.io/spring-security/reference/) also offers the rendered manual with a version selector.
