package com.khesam;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

// Boot scans sibling feature packages below this root. A generated development
// password would accidentally introduce an authentication path outside our policies.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class DezhbanApplication {

    public static void main(String[] args) {
        SpringApplication.run(DezhbanApplication.class, args);
    }
}
