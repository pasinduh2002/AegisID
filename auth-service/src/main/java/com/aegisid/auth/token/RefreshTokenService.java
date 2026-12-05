package com.aegisid.auth.token;

import com.aegisid.auth.audit.AuditEvent;
import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;

@Service
public class RefreshTokenService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final RefreshTokenRepository tokens;
    private final JwtService jwtService;
    private final AuditLogService auditLogs;
    private final UserRepository users;

    public RefreshTokenService(RefreshTokenRepository tokens, JwtService jwtService, AuditLogService auditLogs,
                               UserRepository users) {
        this.tokens = tokens;
        this.jwtService = jwtService;
        this.auditLogs = auditLogs;
        this.users = users;
    }

    @Transactional
    public TokenResponse create(User user) {
        UUID familyId = UUID.randomUUID();
        return issue(user, familyId);
    }

    @Transactional(noRollbackFor = ResponseStatusException.class)
    public TokenResponse rotate(String rawToken, HttpServletRequest request) {
        String tokenHash = hash(rawToken);
        RefreshToken candidate = tokens.findByTokenHash(tokenHash)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token"));
        User user = users.findForUpdateById(candidate.getUser().getId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token"));
        RefreshToken current = tokens.findForUpdateByHash(tokenHash)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid refresh token"));
        if (current.isRevoked()) {
            revokeFamily(current.getTokenFamilyId());
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Refresh token reuse detected");
        }
        if (!current.getExpiresAt().isAfter(Instant.now()) || !user.isEnabled() || user.isLocked()) {
            revokeFamily(current.getTokenFamilyId());
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Refresh token is expired or invalid");
        }
        current.revoke();
        TokenResponse response = issue(user, current.getTokenFamilyId());
        auditLogs.record(AuditEvent.TOKEN_REFRESH, user, request);
        return response;
    }

    @Transactional
    public void revokeAllForUser(UUID userId) {
        tokens.revokeAllForUser(userId);
    }

    @Transactional
    public void revoke(String rawToken, HttpServletRequest request) {
        tokens.findForUpdateByHash(hash(rawToken)).ifPresent(token -> {
            token.revoke();
            auditLogs.record(AuditEvent.LOGOUT, token.getUser(), request);
        });
    }

    private TokenResponse issue(User user, UUID familyId) {
        byte[] randomToken = new byte[32];
        RANDOM.nextBytes(randomToken);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomToken);
        tokens.save(new RefreshToken(user, hash(rawToken), familyId, Instant.now().plus(7, ChronoUnit.DAYS)));
        return TokenResponse.of(jwtService.issueAccessToken(user), rawToken);
    }

    private void revokeFamily(UUID familyId) {
        tokens.findAllByFamily(familyId).forEach(RefreshToken::revoke);
    }

    private static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
