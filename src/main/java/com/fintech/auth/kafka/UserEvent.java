package com.fintech.auth.kafka;

import java.time.Instant;
import java.util.UUID;

/**
 * Event published to the "user-events" Kafka topic.
 * Consumed downstream (e.g. by ai-advisor-service for onboarding context,
 * or a future notification-service for welcome emails).
 */
public record UserEvent(
        String eventType,      // "USER_REGISTERED", "KYC_STATUS_CHANGED"
        UUID userId,
        String email,
        String kycStatus,
        Instant timestamp
) {
    public static UserEvent registered(UUID userId, String email, String kycStatus) {
        return new UserEvent("USER_REGISTERED", userId, email, kycStatus, Instant.now());
    }

    public static UserEvent kycChanged(UUID userId, String email, String kycStatus) {
        return new UserEvent("KYC_STATUS_CHANGED", userId, email, kycStatus, Instant.now());
    }
}
