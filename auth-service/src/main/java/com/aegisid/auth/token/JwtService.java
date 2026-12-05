package com.aegisid.auth.token;

import com.aegisid.auth.user.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

@Service
public class JwtService {
    private static final long ACCESS_TOKEN_SECONDS = 900;

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String issuer;
    private final String keyId;

    public JwtService(@Value("${JWT_PRIVATE_KEY:}") String privateKeyPem,
                      @Value("${JWT_PUBLIC_KEY:}") String publicKeyPem,
                      @Value("${JWT_ISSUER:https://aegisid.local}") String issuer,
                      @Value("${JWT_KEY_ID:aegisid-key-1}") String keyId) {
        this.privateKey = readPrivateKey(privateKeyPem);
        this.publicKey = readPublicKey(publicKeyPem);
        this.issuer = issuer;
        this.keyId = keyId;
    }

    public String issueAccessToken(User user) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(keyId).and()
                .issuer(issuer)
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("roles", user.getRoles().stream().map(Enum::name).sorted().toList())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(ACCESS_TOKEN_SECONDS)))
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(publicKey)
                .requireIssuer(issuer)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public Map<String, Object> jwks() {
        RSAPublicKey rsa = (RSAPublicKey) publicKey;
        return Map.of("keys", List.of(Map.of(
                "kty", "RSA",
                "use", "sig",
                "alg", "RS256",
                "kid", keyId,
                "n", Base64.getUrlEncoder().withoutPadding().encodeToString(unsignedBytes(rsa.getModulus().toByteArray())),
                "e", Base64.getUrlEncoder().withoutPadding().encodeToString(unsignedBytes(rsa.getPublicExponent().toByteArray()))
        )));
    }

    private static byte[] unsignedBytes(byte[] value) {
        return value.length > 1 && value[0] == 0 ? java.util.Arrays.copyOfRange(value, 1, value.length) : value;
    }

    private static PrivateKey readPrivateKey(String pem) {
        try {
            byte[] der = decodePem(pem, "PRIVATE KEY");
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception exception) {
            throw new IllegalStateException("JWT_PRIVATE_KEY must contain a PEM-encoded RSA PKCS#8 private key", exception);
        }
    }

    private static PublicKey readPublicKey(String pem) {
        try {
            byte[] der = decodePem(pem, "PUBLIC KEY");
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception exception) {
            throw new IllegalStateException("JWT_PUBLIC_KEY must contain a PEM-encoded RSA public key", exception);
        }
    }

    private static byte[] decodePem(String pem, String label) {
        String header = "-----BEGIN " + label + "-----";
        String footer = "-----END " + label + "-----";
        if (!pem.contains(header) || !pem.contains(footer)) {
            return Base64.getDecoder().decode(pem.trim());
        }
        String encoded = pem.replace(header, "").replace(footer, "").replaceAll("\\s", "");
        if (encoded.isBlank()) {
            throw new IllegalArgumentException("PEM key is empty");
        }
        return Base64.getDecoder().decode(encoded.getBytes(StandardCharsets.US_ASCII));
    }
}
