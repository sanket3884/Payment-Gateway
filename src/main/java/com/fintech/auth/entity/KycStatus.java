package com.fintech.auth.entity;

/**
 * Simple KYC (Know Your Customer) status tracking.
 * A real-world implementation would integrate with a third-party KYC
 * provider (e.g. Onfido, Jumio) and capture document references,
 * verification timestamps, and rejection reasons — kept simple here
 * by design for this portfolio project.
 */
public enum KycStatus {
    PENDING,
    VERIFIED,
    REJECTED
}
