package com.example.bai2;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.concurrent.TimeUnit;

public class TokenSecurityDemo {
    public static void main(String[] args) {
        InsecureTokenService service = new InsecureTokenService();

        String validToken = service.generateAccessToken("testUser");
        Claims validClaims = service.getClaims(validToken);
        long expirationDurationMs = validClaims.getExpiration().getTime() - validClaims.getIssuedAt().getTime();

        System.out.println("Valid Token:");
        System.out.println(validToken);
        System.out.println("Valid Token status: " + service.validateToken(validToken));
        System.out.println("Issued at: " + validClaims.getIssuedAt());
        System.out.println("Expires at: " + validClaims.getExpiration());
        System.out.println("Expiration duration in minutes: " + TimeUnit.MILLISECONDS.toMinutes(expirationDurationMs));

        System.out.println();
        System.out.println("--- Attacker attempts ---");
        String wrongSecretKey = "WrongSecretKeyForAttackerMustAlsoBe32BytesLong";
        SecretKey attackerKey = Keys.hmacShaKeyFor(wrongSecretKey.getBytes(StandardCharsets.UTF_8));

        String forgedToken = Jwts.builder()
                .subject("admin")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey)
                .compact();

        System.out.println("Forged Admin Token:");
        System.out.println(forgedToken);
        System.out.println("Forged Token status: " + service.validateToken(forgedToken));
    }
}
