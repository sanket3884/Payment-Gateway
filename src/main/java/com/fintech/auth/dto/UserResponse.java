package com.fintech.auth.dto;

import com.fintech.auth.entity.KycStatus;

import java.time.LocalDateTime;
import java.util.UUID;

public record UserResponse(
        UUID id,
        String email,
        String fullName,
        String phoneNumber,
        KycStatus kycStatus,
        LocalDateTime createdAt
) {}
