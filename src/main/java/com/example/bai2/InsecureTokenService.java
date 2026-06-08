package com.example.bai2;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class InsecureTokenService {
    private static final String JWT_SECRET_ENV_NAME = "JWT_SECRET_KEY";
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private final SecretKey signingKey;

    public InsecureTokenService() {
        this.signingKey = Keys.hmacShaKeyFor(loadSecretKeyFromEnvironment().getBytes(StandardCharsets.UTF_8));
    }

    private String loadSecretKeyFromEnvironment() {
        String secretKey = System.getenv(JWT_SECRET_ENV_NAME);

        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalStateException("Missing environment variable: " + JWT_SECRET_ENV_NAME);
        }

        if (secretKey.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(JWT_SECRET_ENV_NAME + " must be at least 32 bytes for HS256");
        }

        return secretKey;
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);

        return Jwts.builder()
                .subject(username)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(signingKey)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(signingKey)
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (Exception e) {
            System.err.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public Claims getClaims(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
