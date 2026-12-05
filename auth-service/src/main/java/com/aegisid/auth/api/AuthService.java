package com.aegisid.auth.api;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.token.RefreshTokenService;
import com.aegisid.auth.token.TokenResponse;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import jakarta.servlet.http.HttpServletRequest;

@Service
public class AuthService {
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenService refreshTokens;
    private final AuditLogService auditLogs;

    public AuthService(UserRepository users, PasswordEncoder passwordEncoder, RefreshTokenService refreshTokens,
                       AuditLogService auditLogs) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokens = refreshTokens;
        this.auditLogs = auditLogs;
    }

    @Transactional
    public User register(String rawEmail, String password) {
        String email = rawEmail.trim().toLowerCase();
        if (users.existsByEmail(email)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }
        return users.save(new User(email, passwordEncoder.encode(password)));
    }

    @Transactional(noRollbackFor = ResponseStatusException.class)
    public TokenResponse login(String rawEmail, String password, HttpServletRequest request) {
        String email = rawEmail.trim().toLowerCase();
        User user = users.findForUpdateByEmail(email).orElse(null);
        if (user == null || !user.isEnabled() || user.isLocked()) {
            auditLogs.record(AuditEvent.LOGIN_FAILED, user, request);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            boolean newlyLocked = user.recordFailedLogin();
            auditLogs.record(AuditEvent.LOGIN_FAILED, user, request);
            if (newlyLocked) {
                refreshTokens.revokeAllForUser(user.getId());
                auditLogs.record(AuditEvent.ACCOUNT_LOCKED, user, request);
            }
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        user.clearFailedLogins();
        auditLogs.record(AuditEvent.LOGIN_SUCCESS, user, request);
        return refreshTokens.create(user);
    }
}
