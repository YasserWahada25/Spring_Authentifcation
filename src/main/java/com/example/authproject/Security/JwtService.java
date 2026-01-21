package com.example.authproject.Security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    private final SecretKey key;
    private final int accessMinutes;
    private final int refreshDays;

    //C’est le “moteur JWT” du projet, gérer tout ce qui concerne le JWT
    public JwtService(
            @Value("${security.jwt.secret}") String secret,
            @Value("${security.jwt.access-minutes}") int accessMinutes,
            @Value("${security.jwt.refresh-days}") int refreshDays
    ) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes());
        this.accessMinutes = accessMinutes;
        this.refreshDays = refreshDays;
    }

    public String generateAccessToken(String email, String role) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(email)
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(accessMinutes * 60L)))
                .signWith(key)
                .compact();
    }

    public String generateRefreshToken(String email) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(email)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(refreshDays * 24L * 3600L)))
                .signWith(key)
                .compact();
    }

    public Jws<Claims> parse(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token);
    }

    public boolean isExpired(String token) {
        Date exp = parse(token).getPayload().getExpiration();
        return exp.before(new Date());
    }

    public String getEmail(String token) {
        return parse(token).getPayload().getSubject();
    }

    public String getRole(String token) {
        Object role = parse(token).getPayload().get("role");
        return role == null ? null : role.toString();
    }
}