package com.aegisid.auth.api;

import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthControllerTest {
    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = new BCryptPasswordEncoder(4);
    private final AuthController controller = new AuthController(users, encoder);

    @Test
    void registerNormalizesEmailAndOnlyReturnsPublicFields() {
        when(users.existsByEmail("person@example.com")).thenReturn(false);
        when(users.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AuthController.UserResponse result = controller.register(
                new AuthController.RegisterRequest(" Person@Example.com ", "correct-horse-battery"));

        assertEquals("person@example.com", result.email());
    }

    @Test
    void loginRejectsUnknownAccountWithGenericUnauthorizedResponse() {
        when(users.findByEmail("missing@example.com")).thenReturn(Optional.empty());

        ResponseStatusException error = assertThrows(ResponseStatusException.class,
                () -> controller.login(new AuthController.LoginRequest("missing@example.com", "not-a-password")));

        assertEquals(401, error.getStatusCode().value());
        assertEquals("Invalid email or password", error.getReason());
    }
}
