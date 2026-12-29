package com.khesam.server.web;

import com.khesam.access.api.AccountChanges.*;
import org.junit.jupiter.api.Test;

import java.util.*;

import static com.khesam.server.web.AccountControlController.parse;
import static org.assertj.core.api.Assertions.*;

class AccountControlControllerTest {
    private final UUID target = UUID.randomUUID(), command = UUID.randomUUID();

    private Map<String, String[]> form() {
        return new HashMap<>(Map.of("subject", new String[]{target.toString()}, "command", new String[]{command.toString()},
                "action", new String[]{"SUSPEND"}, "reason", new String[]{"CUSTOMER_REQUEST"}, "version", new String[]{"0"}));
    }

    @Test void commandIsExplicitAndBoundToOneTargetAndReviewedVersion() {
        var input = form();
        assertThat(parse(input)).isEqualTo(new Command(command, target, 0, Action.SUSPEND, Reason.CUSTOMER_REQUEST));
        input.put("action", new String[]{"RESTORE"});
        assertThatIllegalArgumentException().isThrownBy(() -> parse(input));
        input.put("reason", new String[]{"REVIEW_CLEARED"});
        assertThat(parse(input)).isEqualTo(new Command(command, target, 0, Action.RESTORE, Reason.REVIEW_CLEARED));
    }

    @Test void rejectAmbiguityAndCallerSuppliedIdentity() {
        for (String field : form().keySet()) {
            var input = form();
            var value = input.remove(field)[0];
            assertThatIllegalArgumentException().isThrownBy(() -> parse(input));
            input.put(field, new String[]{value, value});
            assertThatIllegalArgumentException().isThrownBy(() -> parse(input));
        }
        for (String invalid : List.of("-1", "+1", "00", "9223372036854775808")) {
            var input = form();
            input.put("version", new String[]{invalid});
            assertThatIllegalArgumentException().isThrownBy(() -> parse(input));
        }
        for (String field : List.of("actor", "subject", "command")) {
            var input = form();
            input.put(field, new String[]{"0-0-0-0-0"});
            assertThatIllegalArgumentException().isThrownBy(() -> parse(input));
        }
    }
}
