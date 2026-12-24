package com.khesam;

import com.khesam.access.AccessModule;
import com.khesam.authentication.AuthenticationModule;
import com.khesam.clients.ClientsModule;
import com.khesam.grants.GrantsModule;
import com.khesam.identity.IdentityModule;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideOutsideOfPackages;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

class ModuleBoundariesTest {

    @Test
    void featureDependenciesAreExplicitAndAcyclic() {
        JavaClasses classes = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("com.khesam");

        slices().matching("com.khesam.(*)..").should().beFreeOfCycles().check(classes);

        // The protocol adapts browser state. Browser login must also work without the SAS lab.
        noClasses().that().resideInAPackage("com.khesam.server.security.browser..")
                .should().dependOnClassesThat().resideInAPackage("com.khesam.server.security.authorization..")
                .check(classes);

        var apiDependencies = Map.of(
                IdentityModule.class, "",
                AuthenticationModule.class, "com.khesam.identity.api..",
                AccessModule.class, "",
                ClientsModule.class, "com.khesam.access.api..",
                GrantsModule.class, "");

        apiDependencies.forEach((module, allowedApi) -> {
            String own = module.getPackageName() + "..";
            String[] allowed = allowedApi.isEmpty() ? new String[]{own} : new String[]{own, allowedApi};
            // Maven exposes transitive dependencies. Compare both predicates
            // against the same target class so unrelated JDK imports are safe.
            noClasses().that().resideInAPackage(own)
                    .should().dependOnClassesThat(resideInAPackage("com.khesam..")
                            .and(resideOutsideOfPackages(allowed)))
                    .check(classes);
        });

        noClasses().that().resideInAPackage("com.khesam.server..")
                .should().dependOnClassesThat().resideInAPackage("com.khesam.*.data..")
                .check(classes);
    }
}
