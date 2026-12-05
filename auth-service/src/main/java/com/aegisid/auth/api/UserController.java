package com.aegisid.auth.api;

import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final UserRepository users;

    public UserController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/me")
    public UserView me(@AuthenticationPrincipal String subject) {
        User user = users.findById(UUID.fromString(subject))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        return UserView.from(user);
    }

    public record UserView(UUID id, String email, java.util.Set<String> roles) {
        static UserView from(User user) {
            return new UserView(user.getId(), user.getEmail(),
                    user.getRoles().stream().map(Enum::name).collect(java.util.stream.Collectors.toUnmodifiableSet()));
        }
    }
}
