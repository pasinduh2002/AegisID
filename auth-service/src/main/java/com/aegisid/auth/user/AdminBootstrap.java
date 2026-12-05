package com.aegisid.auth.user;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.HashSet;
import java.util.Locale;
import java.util.regex.Pattern;

@Component
public class AdminBootstrap implements ApplicationRunner {
    private static final Pattern STRONG_PASSWORD =
            Pattern.compile("^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^A-Za-z0-9])[!-~]{12,72}$");

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactions;
    private final String email;
    private final String password;

    public AdminBootstrap(UserRepository users, PasswordEncoder passwordEncoder, TransactionTemplate transactions,
                          @Value("${BOOTSTRAP_ADMIN_EMAIL:}") String email,
                          @Value("${BOOTSTRAP_ADMIN_PASSWORD:}") String password) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.transactions = transactions;
        this.email = email;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (email.isBlank() && password.isBlank()) {
            return;
        }
        if (email.isBlank() || !STRONG_PASSWORD.matcher(password).matches()) {
            throw new IllegalStateException("Set both bootstrap admin values and use a strong password");
        }
        transactions.executeWithoutResult(status -> {
            User admin = users.findByEmail(email.trim().toLowerCase(Locale.ROOT))
                    .orElseGet(() -> users.save(new User(email.trim().toLowerCase(Locale.ROOT),
                            passwordEncoder.encode(password))));
            HashSet<Role> roles = new HashSet<>(admin.getRoles());
            roles.add(Role.ADMIN);
            admin.replaceRoles(roles);
        });
    }
}
