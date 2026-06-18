package com.fintech.auth.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Redis-backed rate limiter using the fixed-window counter pattern.
 *
 * Why Redis here: this needs to work correctly across multiple instances
 * of this service running behind a load balancer (e.g. in K8s with 3 pods).
 * An in-memory counter would be per-pod and easily bypassed; Redis gives
 * us a single shared counter with atomic INCR + TTL.
 *
 * Key shape: "rate-limit:login:<email>" -> integer count, expires after
 * the configured window.
 */
@Service
public class RateLimiterService {

    private final StringRedisTemplate redisTemplate;
    private final int maxAttempts;
    private final long windowSeconds;

    private static final String KEY_PREFIX = "rate-limit:login:";

    public RateLimiterService(
            StringRedisTemplate redisTemplate,
            @Value("${app.rate-limit.login-max-attempts}") int maxAttempts,
            @Value("${app.rate-limit.login-window-seconds}") long windowSeconds) {
        this.redisTemplate = redisTemplate;
        this.maxAttempts = maxAttempts;
        this.windowSeconds = windowSeconds;
    }

    /**
     * Increments the attempt counter for this identifier (e.g. email or IP).
     * Returns true if the request should be ALLOWED, false if rate-limited.
     */
    public boolean tryAcquire(String identifier) {
        String key = KEY_PREFIX + identifier;

        Long count = redisTemplate.opsForValue().increment(key);

        if (count != null && count == 1L) {
            // first attempt in this window -> set the expiry
            redisTemplate.expire(key, Duration.ofSeconds(windowSeconds));
        }

        return count != null && count <= maxAttempts;
    }

    /** Call on successful login to immediately clear the counter for that user. */
    public void reset(String identifier) {
        redisTemplate.delete(KEY_PREFIX + identifier);
    }

    public long getRemainingWindowSeconds(String identifier) {
        Long ttl = redisTemplate.getExpire(KEY_PREFIX + identifier);
        return ttl == null ? 0 : ttl;
    }
}
