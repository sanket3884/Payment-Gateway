package com.fintech.auth.controller;

import com.fintech.auth.dto.KycUpdateRequest;
import com.fintech.auth.dto.UserResponse;
import com.fintech.auth.service.UserService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    /** Authenticated user fetching their own profile. */
    @GetMapping("/me")
    public ResponseEntity<UserResponse> getMyProfile(Authentication authentication) {
        UUID userId = (UUID) authentication.getPrincipal();
        return ResponseEntity.ok(userService.getUser(userId));
    }

    /**
     * Internal/service-to-service lookup by id — used by payment-service
     * and ai-advisor-service to confirm a user exists and check KYC status
     * before allowing financial operations. In production this would sit
     * behind network policy / mTLS restricting it to other cluster services.
     */
    @GetMapping("/{userId}")
    public ResponseEntity<UserResponse> getUserById(@PathVariable UUID userId) {
        return ResponseEntity.ok(userService.getUser(userId));
    }

    /** Admin/internal endpoint to advance a user's KYC status. */
    @PatchMapping("/{userId}/kyc-status")
    public ResponseEntity<UserResponse> updateKycStatus(
            @PathVariable UUID userId,
            @Valid @RequestBody KycUpdateRequest request) {
        return ResponseEntity.ok(userService.updateKycStatus(userId, request.kycStatus()));
    }
}
