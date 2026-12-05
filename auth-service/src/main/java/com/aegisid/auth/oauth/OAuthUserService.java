package com.aegisid.auth.oauth;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.token.RefreshTokenService;
import com.aegisid.auth.token.TokenResponse;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import jakarta.servlet.http.HttpServletRequest;

import java.util.Locale;
import java.util.UUID;

@Service
public class OAuthUserService {
    private final OAuthAccountRepository accounts;
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenService refreshTokens;
    private final AuditLogService auditLogs;

    public OAuthUserService(OAuthAccountRepository accounts, UserRepository users,
                            PasswordEncoder passwordEncoder, RefreshTokenService refreshTokens,
                            AuditLogService auditLogs) {
        this.accounts = accounts;
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokens = refreshTokens;
        this.auditLogs = auditLogs;
    }

    @Transactional
    public TokenResponse authenticate(String provider, OAuth2User principal, HttpServletRequest request) {
        String providerSubject = principal.getName();
        User user = accounts.findByProviderAndProviderSubject(provider, providerSubject)
                .map(this::getAccountUser)
                .orElseGet(() -> linkOrCreate(provider, providerSubject, principal));
        if (!user.isEnabled() || user.isLocked()) {
            throw new IllegalStateException("Account is unavailable");
        }
        auditLogs.record(AuditEvent.LOGIN_SUCCESS, user, request);
        return refreshTokens.create(user);
    }

    private User getAccountUser(OAuthAccount account) {
        return account.getUser();
    }

    private User linkOrCreate(String provider, String providerSubject, OAuth2User principal) {
        String email = stringAttribute(principal, "email");
        boolean verified = Boolean.TRUE.equals(principal.getAttribute("email_verified"));
        User user = verified && email != null
                ? users.findByEmail(email.trim().toLowerCase(Locale.ROOT)).orElseGet(() -> createUser(email))
                : createUser(provider + "-" + providerSubject + "@oauth.aegisid.invalid");
        accounts.save(new OAuthAccount(user, provider, providerSubject));
        return user;
    }

    private User createUser(String email) {
        return users.save(new User(email.trim().toLowerCase(Locale.ROOT),
                passwordEncoder.encode(UUID.randomUUID().toString())));
    }

    private static String stringAttribute(OAuth2User principal, String name) {
        Object value = principal.getAttribute(name);
        return value instanceof String text && !text.isBlank() ? text : null;
    }
}
