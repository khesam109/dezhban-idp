package com.khesam.grants.data;

import org.springframework.core.io.ClassPathResource;
import java.io.IOException;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class LifecycleSql {
    private LifecycleSql() {}
    public static String familyLock() throws IOException { return OracleGrantStore.sql("refresh/lock"); }
    public static String read(String name) throws IOException {
        return new ClassPathResource("grants/lifecycle/" + name + ".sql").getContentAsString(UTF_8);
    }
}
