package com.aegisid.auth.api;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.user.Role;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import com.aegisid.auth.token.RefreshTokenService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.server.ResponseStatusException;

import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/admin/users")
@PreAuthorize("hasRole('ADMIN')")
public class AdminUserController {
    private final UserRepository users;
    private final AuditLogService auditLogs;
    private final RefreshTokenService refreshTokens;

    public AdminUserController(UserRepository users, AuditLogService auditLogs, RefreshTokenService refreshTokens) {
        this.users = users;
        this.auditLogs = auditLogs;
        this.refreshTokens = refreshTokens;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public Page<UserView> list(Pageable pageable) {
        return users.findAll(pageable).map(UserView::from);
    }

    @PutMapping("/{id}/roles")
    @Transactional
    public UserView assignRoles(@PathVariable UUID id, @Valid @RequestBody RoleRequest request,
                                HttpServletRequest servletRequest) {
        User user = findUser(id);
        user.replaceRoles(request.roles());
        auditLogs.record(AuditEvent.ROLE_CHANGED, user, servletRequest);
        return UserView.from(user);
    }

    @PutMapping("/{id}/lock")
    @Transactional
    public UserView setLock(@PathVariable UUID id, @Valid @RequestBody LockRequest request,
                            HttpServletRequest servletRequest) {
        User user = findUser(id);
        if (request.locked()) {
            user.lock();
            refreshTokens.revokeAllForUser(user.getId());
            auditLogs.record(AuditEvent.ACCOUNT_LOCKED, user, servletRequest);
        } else {
            user.unlock();
        }
        return UserView.from(user);
    }

    @PutMapping("/{id}/deactivate")
    @Transactional
    public UserView deactivate(@PathVariable UUID id) {
        User user = findUser(id);
        user.deactivate();
        refreshTokens.revokeAllForUser(user.getId());
        return UserView.from(user);
    }

    private User findUser(UUID id) {
        return users.findForUpdateById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    public record RoleRequest(@NotEmpty Set<@NotNull Role> roles) {}
    public record LockRequest(@NotNull Boolean locked) {}
    public record UserView(UUID id, String email, Set<String> roles, boolean enabled, boolean locked) {
        static UserView from(User user) {
            return new UserView(user.getId(), user.getEmail(),
                    user.getRoles().stream().map(Enum::name).collect(Collectors.toUnmodifiableSet()),
                    user.isEnabled(), user.isLocked());
        }
    }
}
