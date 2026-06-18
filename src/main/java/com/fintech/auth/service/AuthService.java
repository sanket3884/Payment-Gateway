package com.fintech.auth.service;

import com.fintech.auth.dto.AuthResponse;
import com.fintech.auth.dto.LoginRequest;
import com.fintech.auth.dto.RegisterRequest;
import com.fintech.auth.entity.RefreshToken;
import com.fintech.auth.entity.User;
import com.fintech.auth.exception.EmailAlreadyExistsException;
import com.fintech.auth.exception.InvalidCredentialsException;
import com.fintech.auth.exception.InvalidTokenException;
import com.fintech.auth.exception.RateLimitExceededException;
import com.fintech.auth.kafka.UserEvent;
import com.fintech.auth.kafka.UserEventProducer;
import com.fintech.auth.repository.RefreshTokenRepository;
import com.fintech.auth.repository.UserRepository;
import com.fintech.auth.security.JwtService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.UUID;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RateLimiterService rateLimiterService;
    private final UserEventProducer userEventProducer;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RateLimiterService rateLimiterService,
            UserEventProducer userEventProducer) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.rateLimiterService = rateLimiterService;
        this.userEventProducer = userEventProducer;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new EmailAlreadyExistsException(request.email());
        }

        User user = User.builder()
                .email(request.email().toLowerCase().trim())
                .passwordHash(passwordEncoder.encode(request.password()))
                .fullName(request.fullName())
                .phoneNumber(request.phoneNumber())
                .build();

        user = userRepository.save(user);
        log.info("Registered new user: {}", user.getId());

        userEventProducer.publish(
                UserEvent.registered(user.getId(), user.getEmail(), user.getKycStatus().name()));

        return issueTokenPair(user);
    }

    @Transactional
    public AuthResponse login(LoginRequest request, String clientIp) {
        String rateLimitKey = request.email().toLowerCase().trim();

        if (!rateLimiterService.tryAcquire(rateLimitKey)) {
            long retryAfter = rateLimiterService.getRemainingWindowSeconds(rateLimitKey);
            throw new RateLimitExceededException(
                    "Too many login attempts. Try again in " + retryAfter + " seconds.");
        }

        User user = userRepository.findByEmail(request.email().toLowerCase().trim())
                .orElseThrow(InvalidCredentialsException::new);

        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }

        if (!user.isEnabled()) {
            throw new InvalidCredentialsException();
        }

        // successful login -> clear the rate limit counter
        rateLimiterService.reset(rateLimitKey);

        log.info("User logged in: {}", user.getId());
        return issueTokenPair(user);
    }

    @Transactional
    public AuthResponse refresh(String refreshToken) {
        if (!jwtService.isValid(refreshToken) || !"refresh".equals(jwtService.extractTokenType(refreshToken))) {
            throw new InvalidTokenException("Invalid or expired refresh token");
        }

        String tokenHash = hash(refreshToken);
        RefreshToken stored = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new InvalidTokenException("Refresh token not recognized"));

        if (stored.isRevoked() || stored.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new InvalidTokenException("Refresh token has been revoked or expired");
        }

        UUID userId = jwtService.extractUserId(refreshToken);
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new InvalidTokenException("User no longer exists"));

        // Rotate: revoke the old refresh token and issue a brand new pair.
        // This limits the blast radius if a refresh token is ever stolen.
        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        log.info("Refreshed tokens for user: {}", user.getId());
        return issueTokenPair(user);
    }

    @Transactional
    public void logout(UUID userId) {
        refreshTokenRepository.revokeAllForUser(userId);
        log.info("Logged out (revoked all refresh tokens) for user: {}", userId);
    }

    // ---------------------------------------------------------------

    private AuthResponse issueTokenPair(User user) {
        String accessToken = jwtService.generateAccessToken(
                user.getId(), user.getEmail(), user.getRole().name(), user.getKycStatus().name());
        String refreshToken = jwtService.generateRefreshToken(user.getId());

        RefreshToken entity = RefreshToken.builder()
                .userId(user.getId())
                .tokenHash(hash(refreshToken))
                .expiresAt(LocalDateTime.now().plusSeconds(jwtService.getRefreshTokenExpirationMs() / 1000))
                .build();
        refreshTokenRepository.save(entity);

        return new AuthResponse(
                user.getId(),
                user.getEmail(),
                user.getFullName(),
                user.getKycStatus(),
                accessToken,
                refreshToken,
                jwtService.getAccessTokenExpirationMs()
        );
    }

    /** SHA-256 hash so raw refresh tokens are never persisted in the DB. */
    private String hash(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(value.getBytes());
            return Base64.getEncoder().encodeToString(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
