package com.example.authproject.Service;

import com.example.authproject.Model.Role;
import com.example.authproject.Model.User;
import com.example.authproject.Repository.UserRepository;
import com.example.authproject.Security.JwtService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    //  StringRedisTemplate directement à Redis, stocker hash refresh ,vérifier refresh , supprimer refresh (logout)

    private final StringRedisTemplate redis;
    private final int refreshDays;


    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       StringRedisTemplate redis,
                       @Value("${security.jwt.refresh-days}") int refreshDays) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.redis = redis;
        this.refreshDays = refreshDays;
    }

    // ===== REGISTER =====
    public void register(String email, String password) {
        if (email == null || email.isBlank() || password == null || password.isBlank()) {
            throw new IllegalArgumentException("Email et mot de passe sont obligatoires");
        }
        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("Email déjà utilisé");
        }

        User u = new User();
        u.setEmail(email);
        u.setPassword(passwordEncoder.encode(password));
        u.setRole(Role.USER);

        userRepository.save(u);
    }

    // ===== LOGIN =====
    public String login(String email, String password, HttpServletResponse response) {
        if (email == null || password == null) {
            throw new IllegalArgumentException("Email et mot de passe sont obligatoires");
        }

        User u = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("Email ou mot de passe incorrect"));

        if (!passwordEncoder.matches(password, u.getPassword())) {
            throw new IllegalArgumentException("Email ou mot de passe incorrect");
        }

        String role = "ROLE_" + u.getRole().name();
        String accessToken = jwtService.generateAccessToken(u.getEmail(), role);
        String refreshToken = jwtService.generateRefreshToken(u.getEmail());

        // Stocker hash refresh dans Redis (clé rt:<userId>)
        redis.opsForValue().set(redisKey(u.getId()), sha256(refreshToken), Duration.ofDays(refreshDays));

        // Cookie httpOnly
        setRefreshCookie(response, refreshToken);

        return accessToken;
    }


    // ===== REFRESH =====
    public String refresh(HttpServletRequest request) {
        String refreshToken = readRefreshCookie(request);
        if (refreshToken == null) {
            throw new IllegalArgumentException("Refresh token manquant");
        }

        // Valider le refresh JWT (parse vérifie signature + exp)
        String email = jwtService.getEmail(refreshToken);

        User u = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("Utilisateur introuvable"));

        // Vérifier hash dans Redis
        String savedHash = redis.opsForValue().get(redisKey(u.getId()));
        if (savedHash == null || !savedHash.equals(sha256(refreshToken))) {
            throw new IllegalArgumentException("Refresh token invalide ou révoqué");
        }

        String role = "ROLE_" + u.getRole().name();
        return jwtService.generateAccessToken(u.getEmail(), role);
    }


    // ===== LOGOUT =====
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        String refreshToken = readRefreshCookie(request);

        if (refreshToken != null) {
            try {
                String email = jwtService.getEmail(refreshToken);
                userRepository.findByEmail(email)
                        .ifPresent(u -> redis.delete(redisKey(u.getId())));
            } catch (Exception ignored) {
                // token invalide => on supprime juste cookie
            }
        }

        clearRefreshCookie(response);
    }


    // ===== Helpers Redis =====
    private String redisKey(Long userId) {
        return "rt:" + userId;
    }

    // ===== Helpers cookie =====
    private void setRefreshCookie(HttpServletResponse response, String refreshToken) {
        Cookie cookie = new Cookie("refreshToken", refreshToken);
        cookie.setHttpOnly(true);
        cookie.setSecure(false); // ✅ true en HTTPS
        cookie.setPath("/");
        cookie.setMaxAge(refreshDays * 24 * 3600);
        response.addCookie(cookie);
    }

    private void clearRefreshCookie(HttpServletResponse response) {
        Cookie cookie = new Cookie("refreshToken", "");
        cookie.setHttpOnly(true);
        cookie.setSecure(false);
        cookie.setPath("/");
        cookie.setMaxAge(0);
        response.addCookie(cookie);
    }

    private String readRefreshCookie(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        for (Cookie c : request.getCookies()) {
            if ("refreshToken".equals(c.getName())) return c.getValue();
        }
        return null;
    }

    // ===== Hash (SHA-256) =====
    private String sha256(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("Erreur SHA-256", e);
        }
    }
}
