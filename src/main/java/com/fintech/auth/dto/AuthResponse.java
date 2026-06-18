package com.fintech.auth.dto;

import com.fintech.auth.entity.KycStatus;

import java.util.UUID;

public record AuthResponse(
        UUID userId,
        String email,
        String fullName,
        KycStatus kycStatus,
        String accessToken,
        String refreshToken,
        long accessTokenExpiresInMs
) {}
