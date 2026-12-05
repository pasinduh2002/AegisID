package com.aegisid.auth.api;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.token.RefreshTokenService;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Validation;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthServiceTest {
    @Test
    void fiveBadPasswordsLockTheAccountAndAuditTheTransition() {
        UserRepository users = mock(UserRepository.class);
        AuditLogService auditLogs = mock(AuditLogService.class);
        RefreshTokenService refreshTokens = mock(RefreshTokenService.class);
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(4);
        User user = new User("person@example.com", encoder.encode("GoodPassword123!"));
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(users.findForUpdateByEmail("person@example.com")).thenReturn(Optional.of(user));
        AuthService service = new AuthService(users, encoder, refreshTokens, auditLogs);

        for (int attempt = 0; attempt < 5; attempt++) {
            assertThrows(ResponseStatusException.class,
                    () -> service.login("person@example.com", "wrong-password", request));
        }

        assertTrue(user.isLocked());
        assertEquals(0, user.getFailedLoginAttempts());
        verify(auditLogs, times(5)).record(eq(AuditEvent.LOGIN_FAILED), eq(user), eq(request));
        verify(auditLogs).record(eq(AuditEvent.ACCOUNT_LOCKED), eq(user), eq(request));
        verify(refreshTokens).revokeAllForUser(user.getId());
    }

    @Test
    void registrationPasswordMustSatisfyThePasswordPolicy() {
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            var validator = factory.getValidator();
            var weak = new AuthController.RegisterRequest("person@example.com", "alllowercase123!");
            var strong = new AuthController.RegisterRequest("person@example.com", "GoodPassword123!");

            assertEquals(1, validator.validate(weak).size());
            assertTrue(validator.validate(strong).isEmpty());
        }
    }
}
