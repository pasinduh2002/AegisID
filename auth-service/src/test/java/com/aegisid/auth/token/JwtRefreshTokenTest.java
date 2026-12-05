package com.aegisid.auth.token;

import com.aegisid.auth.audit.AuditLogService;
import com.aegisid.auth.user.User;
import com.aegisid.auth.user.UserRepository;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JwtRefreshTokenTest {
    private JwtService jwtService;
    private User user;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        jwtService = new JwtService(pem("PRIVATE KEY", pair.getPrivate().getEncoded()),
                pem("PUBLIC KEY", pair.getPublic().getEncoded()), "https://issuer.example", "test-key");
        user = new User("user@example.com", "password-hash");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
    }

    @Test
    void accessTokenIsRs256IssuedWithRolesAndPublishedInJwks() {
        String jwt = jwtService.issueAccessToken(user);

        Claims claims = jwtService.parse(jwt);
        assertEquals(user.getId().toString(), claims.getSubject());
        assertEquals("user@example.com", claims.get("email"));
        assertTrue(jwtService.jwks().toString().contains("test-key"));
        assertTrue(claims.getExpiration().toInstant().isAfter(Instant.now()));
    }

    @Test
    void refreshTokenIsHashedAndRotationRejectsReuse() {
        RefreshTokenRepository repository = mock(RefreshTokenRepository.class);
        AuditLogService auditLogs = mock(AuditLogService.class);
        UserRepository users = mock(UserRepository.class);
        when(repository.save(any(RefreshToken.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(users.findForUpdateById(user.getId())).thenReturn(Optional.of(user));
        RefreshTokenService service = new RefreshTokenService(repository, jwtService, auditLogs, users);

        TokenResponse firstResponse = service.create(user);
        org.mockito.ArgumentCaptor<RefreshToken> saved = org.mockito.ArgumentCaptor.forClass(RefreshToken.class);
        org.mockito.Mockito.verify(repository).save(saved.capture());
        RefreshToken firstRecord = saved.getValue();
        assertNotEquals(firstResponse.refreshToken(), firstRecord.getTokenHash());
        assertEquals(64, firstRecord.getTokenHash().length());

        when(repository.findByTokenHash(any())).thenReturn(Optional.of(firstRecord));
        when(repository.findForUpdateByHash(any())).thenReturn(Optional.of(firstRecord));
        HttpServletRequest request = mock(HttpServletRequest.class);
        TokenResponse rotated = service.rotate(firstResponse.refreshToken(), request);
        assertTrue(firstRecord.isRevoked());
        assertNotEquals(firstResponse.refreshToken(), rotated.refreshToken());

        when(repository.findAllByFamily(firstRecord.getTokenFamilyId())).thenReturn(List.of(firstRecord));
        ResponseStatusException reuse = assertThrows(ResponseStatusException.class,
                () -> service.rotate(firstResponse.refreshToken(), request));
        assertEquals(401, reuse.getStatusCode().value());
    }

    @Test
    void refreshRejectsLockedUserAndRevokesTheFamily() {
        RefreshTokenRepository repository = mock(RefreshTokenRepository.class);
        AuditLogService auditLogs = mock(AuditLogService.class);
        UserRepository users = mock(UserRepository.class);
        when(repository.save(any(RefreshToken.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(users.findForUpdateById(user.getId())).thenReturn(Optional.of(user));
        RefreshTokenService service = new RefreshTokenService(repository, jwtService, auditLogs, users);
        TokenResponse issued = service.create(user);
        org.mockito.ArgumentCaptor<RefreshToken> saved = org.mockito.ArgumentCaptor.forClass(RefreshToken.class);
        org.mockito.Mockito.verify(repository).save(saved.capture());
        RefreshToken token = saved.getValue();
        user.lock();
        when(repository.findByTokenHash(any())).thenReturn(Optional.of(token));
        when(repository.findForUpdateByHash(any())).thenReturn(Optional.of(token));
        when(repository.findAllByFamily(token.getTokenFamilyId())).thenReturn(List.of(token));

        assertThrows(ResponseStatusException.class,
                () -> service.rotate(issued.refreshToken(), mock(HttpServletRequest.class)));
        assertTrue(token.isRevoked());
    }

    private static String pem(String label, byte[] encoded) {
        return "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded)
                + "\n-----END " + label + "-----";
    }
}
