package com.fintech.auth.service;

import com.fintech.auth.dto.UserResponse;
import com.fintech.auth.entity.User;
import com.fintech.auth.exception.UserNotFoundException;
import com.fintech.auth.kafka.UserEvent;
import com.fintech.auth.kafka.UserEventProducer;
import com.fintech.auth.repository.UserRepository;
import com.fintech.auth.entity.KycStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    private final UserRepository userRepository;
    private final UserEventProducer userEventProducer;

    public UserService(UserRepository userRepository, UserEventProducer userEventProducer) {
        this.userRepository = userRepository;
        this.userEventProducer = userEventProducer;
    }

    /**
     * Cached in Redis under key "users::<userId>" so Payment/AI-Advisor
     * services' frequent "is this user KYC-verified?" checks (via the
     * internal endpoint) don't hammer Postgres on every request.
     */
    @Cacheable(value = "users", key = "#userId")
    public UserResponse getUser(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException(userId));
        return toResponse(user);
    }

    @Transactional
    @CacheEvict(value = "users", key = "#userId")
    public UserResponse updateKycStatus(UUID userId, KycStatus newStatus) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException(userId));

        user.setKycStatus(newStatus);
        user = userRepository.save(user);

        log.info("KYC status for user {} updated to {}", userId, newStatus);
        userEventProducer.publish(UserEvent.kycChanged(user.getId(), user.getEmail(), newStatus.name()));

        return toResponse(user);
    }

    private UserResponse toResponse(User user) {
        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getFullName(),
                user.getPhoneNumber(),
                user.getKycStatus(),
                user.getCreatedAt()
        );
    }
}
