package com.aegisid.auth.api;

import com.aegisid.auth.user.User;
import com.aegisid.auth.token.RefreshTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.server.ResponseStatusException;
import jakarta.servlet.http.HttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;

class AuthControllerTest {
    private final AuthService authService = mock(AuthService.class);
    private final RefreshTokenService refreshTokens = mock(RefreshTokenService.class);
    private final AuthController controller = new AuthController(authService, refreshTokens);

    @Test
    void registerReturnsOnlyPublicUserFields() {
        when(authService.register(" Person@Example.com ", "correct-horse-battery"))
                .thenReturn(new com.aegisid.auth.user.User("person@example.com", new BCryptPasswordEncoder(4).encode("x")));

        AuthController.UserResponse result = controller.register(
                new AuthController.RegisterRequest(" Person@Example.com ", "correct-horse-battery"));

        assertEquals("person@example.com", result.email());
    }

    @Test
    void loginRejectsUnknownAccountWithGenericUnauthorizedResponse() {
        when(authService.login(eq("missing@example.com"), eq("not-a-password"), any(HttpServletRequest.class)))
                .thenThrow(new ResponseStatusException(org.springframework.http.HttpStatus.UNAUTHORIZED,
                        "Invalid email or password"));

        ResponseStatusException error = assertThrows(ResponseStatusException.class,
                () -> controller.login(new AuthController.LoginRequest("missing@example.com", "not-a-password"),
                        mock(HttpServletRequest.class)));

        assertEquals(401, error.getStatusCode().value());
        assertEquals("Invalid email or password", error.getReason());
    }
}
