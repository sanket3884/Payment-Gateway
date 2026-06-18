package com.fintech.auth.dto;

import com.fintech.auth.entity.KycStatus;
import jakarta.validation.constraints.NotNull;

public record KycUpdateRequest(
        @NotNull KycStatus kycStatus
) {}
