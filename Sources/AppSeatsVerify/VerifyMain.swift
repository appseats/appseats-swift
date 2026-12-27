import CryptoKit
import Foundation
import AppSeats

private struct VerifyError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private func check(_ condition: Bool, _ message: String) throws {
    if !condition {
        throw VerifyError(message)
    }
}

private func base64URLEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private struct ConformanceFixture: Decodable {
    struct RevocationSection: Decodable {
        let typ: String
        let nonce: String
        let claims: RevocationClaims
        let compactToken: String

        enum CodingKeys: String, CodingKey {
            case typ
            case nonce
            case claims
            case compactToken = "compact_token"
        }
    }

    struct DeviceDerivationSection: Decodable {
        let domain: String
        let productNamespace: String
        let platformUuid: String
        let expectedDeviceRef: String

        enum CodingKeys: String, CodingKey {
            case domain
            case productNamespace = "product_namespace"
            case platformUuid = "platform_uuid"
            case expectedDeviceRef = "expected_device_ref"
        }
    }

    let kid: String
    let typ: String
    let publicKeyB64url: String
    let claims: LeaseClaims
    let compactLease: String
    let revocation: RevocationSection
    let deviceDerivation: DeviceDerivationSection

    enum CodingKeys: String, CodingKey {
        case kid
        case typ
        case publicKeyB64url = "public_key_b64url"
        case claims
        case compactLease = "compact_lease"
        case revocation
        case deviceDerivation = "device_derivation"
    }
}

private enum MockRefreshBehavior {
    case ok
    case rotatesButLeaseUnverifiable
    case unsignedForbidden
    case wrongNonceForbidden
    case signedForbidden
}

private final class MockTransport: LeaseTransport, @unchecked Sendable {
    let signingKey: Curve25519.Signing.PrivateKey
    let kid = "k_test_2026_01"
    var serverNow: Int64 = 1_776_300_000
    var behavior: MockRefreshBehavior = .ok
    var enrollEvicted: [String] = []
    var seatOverLimit: Bool = false
    var lastEnrolledLegacyInstanceId: String?
    var lastRefreshCredential: String?

    init(signingKey: Curve25519.Signing.PrivateKey) {
        self.signingKey = signingKey
    }

    func enroll(
        licenseKey: String,
        deviceRef: String,
        deviceLabel: String,
        trialAttempt: String?,
        legacyInstanceId: String?
    ) async throws -> LeaseResponse {
        lastEnrolledLegacyInstanceId = legacyInstanceId
        return LeaseResponse(
            schema: 1,
            lease: try mintLease(
                device: deviceRef,
                iat: serverNow,
                refreshAfter: serverNow + 86_400,
                exp: serverNow + 2_592_000
            ),
            refreshCredential: String(repeating: "A", count: 43),
            evictedDevices: enrollEvicted
        )
    }

    func startCardlessTrial(
        deviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse {
        LeaseResponse(
            schema: 1,
            lease: try mintLease(
                device: deviceRef,
                iat: serverNow,
                refreshAfter: serverNow + 86_400,
                exp: serverNow + 14 * 86_400
            ),
            refreshCredential: String(repeating: "T", count: 43),
            evictedDevices: []
        )
    }

    func refresh(
        refreshCredential: String,
        deviceRef: String,
        nonce: String
    ) async throws -> LeaseResponse {
        lastRefreshCredential = refreshCredential
        switch behavior {
        case .rotatesButLeaseUnverifiable:
            return LeaseResponse(
                schema: 1,
                lease: try mintLease(
                    device: "another-device-entirely",
                    iat: serverNow + 90_000,
                    refreshAfter: serverNow + 176_400,
                    exp: serverNow + 2_682_000
                ),
                refreshCredential: String(repeating: "D", count: 43),
                evictedDevices: []
            )
        case .ok:
            return LeaseResponse(
                schema: 1,
                lease: try mintLease(
                    device: deviceRef,
                    iat: serverNow + 90_000,
                    refreshAfter: serverNow + 176_400,
                    exp: serverNow + 2_682_000
                ),
                refreshCredential: String(repeating: "B", count: 43),
                evictedDevices: []
            )
        case .unsignedForbidden:
            throw TransportError(kind: .licenseNotEligible, message: "captive_portal_403")
        case .wrongNonceForbidden:
            throw TransportError(
                kind: .licenseNotEligible,
                message: "license_not_eligible",
                revocationToken: try signRevocation(
                    device: deviceRef,
                    nonce: "wrong_nonce_value_1234",
                    iat: serverNow + 90_000
                )
            )
        case .signedForbidden:
            throw TransportError(
                kind: .licenseNotEligible,
                message: "license_not_eligible",
                revocationToken: try signRevocation(
                    device: deviceRef,
                    nonce: nonce,
                    iat: serverNow + 90_000
                )
            )
        }
    }

    func transfer(
        refreshCredential: String,
        previousDeviceRef: String,
        newDeviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse {
        LeaseResponse(
            schema: 1,
            lease: try mintLease(
                device: newDeviceRef,
                iat: serverNow + 1_000,
                refreshAfter: serverNow + 87_400,
                exp: serverNow + 2_593_000
            ),
            refreshCredential: String(repeating: "C", count: 43),
            evictedDevices: []
        )
    }

    func deactivate(refreshCredential: String, deviceRef: String) async throws {}

    func checkTrialEligibility(deviceRef: String) async throws -> TrialEligibilityResponse {
        TrialEligibilityResponse(schema: 1, status: .available)
    }

    func createTrialCheckout(
        plan: TrialCheckoutPlan,
        deviceRef: String,
        trialAttempt: String
    ) async throws -> TrialCheckoutResponse {
        TrialCheckoutResponse(
            schema: 1,
            checkoutUrl: "https://checkout.example.test/\(trialAttempt)",
            expiresAt: serverNow + 3600
        )
    }

    func createPortalSession(refreshCredential: String, deviceRef: String) async throws -> PortalSession {
        PortalSession(
            schema: 1,
            portalUrl: "https://portal.example.test",
            expiresAt: serverNow + 3600
        )
    }

    func listDevices(refreshCredential: String, deviceRef: String) async throws -> [ActivatedDevice] {
        [
            ActivatedDevice(
                activationRef: "act:current",
                deviceLabel: "Upgraded Mac",
                isCurrentDevice: true,
                seatOverLimit: false,
                createdAt: serverNow
            ),
            ActivatedDevice(
                activationRef: "act:old",
                deviceLabel: "Old Mac mini",
                isCurrentDevice: false,
                seatOverLimit: false,
                createdAt: serverNow - 1000
            ),
        ]
    }

    func deactivateDevice(
        refreshCredential: String,
        deviceRef: String,
        targetActivationRef: String
    ) async throws -> [ActivatedDevice] {
        if targetActivationRef == "act:old" {
            return [
                ActivatedDevice(
                    activationRef: "act:current",
                    deviceLabel: "Upgraded Mac",
                    isCurrentDevice: true,
                    seatOverLimit: false,
                    createdAt: serverNow
                ),
            ]
        }
        return []
    }

    private func mintLease(device: String, iat: Int64, refreshAfter: Int64, exp: Int64) throws -> String {
        let header: [String: String] = [
            "alg": "EdDSA",
            "kid": kid,
            "typ": AppSeatsConstants.defaultLeaseJWSType,
        ]
        var payload: [String: Any] = [
            "schema": 1,
            "iss": "https://licenses.example.test",
            "aud": "matchline",
            "sub": "subj:1",
            "jti": "lease:\(iat)",
            "iat": iat,
            "nbf": iat,
            "refresh_after": refreshAfter,
            "exp": exp,
            "device": device,
            "basis": "subscription",
            "commercial_status": "active",
            "access": "full",
            "plan": "matchline-pro",
            "entitlements": ["pro"],
            "policy_version": "2026-12-16-v1",
            "subscription_ends_at": exp,
        ]
        if seatOverLimit {
            payload["seat_over_limit"] = true
        }
        return try signCompactJWS(header: header, payload: payload)
    }

    private func signRevocation(device: String, nonce: String, iat: Int64) throws -> String {
        let header: [String: String] = [
            "alg": "EdDSA",
            "kid": kid,
            "typ": AppSeatsConstants.revocationJWSType,
        ]
        let payload: [String: Any] = [
            "schema": 1,
            "iss": "https://licenses.example.test",
            "aud": "matchline",
            "device": device,
            "nonce": nonce,
            "iat": iat,
            "reason": "license_not_eligible",
        ]
        return try signCompactJWS(header: header, payload: payload)
    }

    private func signCompactJWS(header: [String: String], payload: [String: Any]) throws -> String {
        let hData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
        let pData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let input = "\(base64URLEncode(hData)).\(base64URLEncode(pData))"
        let sig = try signingKey.signature(for: Data(input.utf8))
        return "\(input).\(base64URLEncode(sig))"
    }
}

@main
struct AppSeatsVerifyCLI {
    private static let deviceA = "device:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private static let deviceB = "device:v1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

    private static func loadFixture() throws -> ConformanceFixture {
        let sourceURL = URL(fileURLWithPath: #filePath)
        let repoRoot = sourceURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let fixtureURL = repoRoot.appendingPathComponent("fixtures/conformance-v1.json")
        let data = try Data(contentsOf: fixtureURL)
        return try JSONDecoder().decode(ConformanceFixture.self, from: data)
    }

    static func main() async throws {
        // 1. conformance_vectors
        let fixture = try loadFixture()
        let derived = try DeviceIdentity.deriveDeviceRef(
            domain: fixture.deviceDerivation.domain,
            productNamespace: fixture.deviceDerivation.productNamespace,
            platformUUID: fixture.deviceDerivation.platformUuid
        )
        try check(derived == fixture.deviceDerivation.expectedDeviceRef, "device_ref derivation mismatch")

        let policy = try LeasePolicy(
            issuer: fixture.claims.iss,
            audience: fixture.claims.aud,
            deviceRef: fixture.claims.device,
            jwsType: fixture.typ,
            knownEntitlements: Set(fixture.claims.entitlements)
        )
        let trusted = try TrustedKey.parseJSON(
            #"[{"kid":"\#(fixture.kid)","algorithm":"EdDSA","public_key_b64url":"\#(fixture.publicKeyB64url)"}]"#
        )
        let verifier = try LeaseVerifier(policy: policy, trustedKeys: trusted)

        let verified = try verifier.verify(fixture.compactLease, now: fixture.claims.iat + 60)
        try check(verified.claims == fixture.claims, "verified lease claims mismatch")
        try check(verified.signingKeyId == fixture.kid, "signing kid mismatch")

        let revocation = try verifier.verifyRevocation(
            fixture.revocation.compactToken,
            expectedNonce: fixture.revocation.nonce,
            now: fixture.revocation.claims.iat + 10
        )
        try check(revocation == fixture.revocation.claims, "revocation claims mismatch")

        do {
            _ = try verifier.verifyRevocation(
                fixture.revocation.compactToken,
                expectedNonce: "wrong-nonce",
                now: fixture.revocation.claims.iat + 10
            )
            throw VerifyError("expected wrongNonceBinding failure")
        } catch let err as LeaseVerificationError {
            try check(err == .wrongNonceBinding, "unexpected revocation error: \(err)")
        }
        print("PASS conformance_vectors")

        // 2. live_macos_iokit_device_identity
        let d1 = try DeviceIdentity.currentDeviceRef(productNamespace: "matchline")
        let d2 = try DeviceIdentity.currentDeviceRef(productNamespace: "matchline")
        let other = try DeviceIdentity.currentDeviceRef(productNamespace: "quickclip")
        try check(d1.hasPrefix("device:v1:"), "expected device:v1: prefix")
        try check(d1 == d2, "currentDeviceRef not deterministic")
        try check(d1 != other, "product namespace must isolate deviceRef")
        print("PASS live_macos_iokit_device_identity")

        // 3. tampered_signature_and_duplicate_json_keys
        var tampered = Array(fixture.compactLease)
        tampered[tampered.count - 2] = tampered[tampered.count - 2] == "A" ? "B" : "A"
        do {
            _ = try verifier.verify(String(tampered), now: fixture.claims.iat + 60)
            throw VerifyError("expected invalidSignature")
        } catch let err as LeaseVerificationError {
            try check(err == .invalidSignature, "expected invalidSignature, got \(err)")
        }

        let dupHeader = base64URLEncode(Data(#"{"alg":"EdDSA","alg":"none","kid":"k_test_2026_01","typ":"appseats-lease+jwt"}"#.utf8))
        let parts = fixture.compactLease.split(separator: ".")
        let dupToken = "\(dupHeader).\(parts[1]).\(parts[2])"
        do {
            _ = try verifier.verify(dupToken, now: fixture.claims.iat + 60)
            throw VerifyError("expected malformedToken for duplicate JSON key")
        } catch let err as LeaseVerificationError {
            try check(err == .malformedToken, "expected malformedToken, got \(err)")
        }
        print("PASS tampered_signature_and_duplicate_json_keys")

        // 4. signed_nonced_revocation_vs_offline_grace
        let key = Curve25519.Signing.PrivateKey()
        let transport = MockTransport(signingKey: key)
        let store = InMemorySecretStore()
        let config = LicenseClientConfig(
            issuer: "https://licenses.example.test",
            audience: "matchline",
            productNamespace: "matchline",
            trustedKeys: [TrustedKey(kid: transport.kid, publicKey: key.publicKey.rawRepresentation)],
            knownEntitlements: ["pro"]
        )
        let client = try LeaseClient(
            config: config,
            store: store,
            transport: transport,
            deviceRefOverride: deviceA
        )

        let elig = try await client.checkTrialEligibility()
        try check(elig == .available, "expected available trial eligibility")
        let trialCheckout = try await client.startTrial(plan: .monthly)
        try check(trialCheckout.checkoutUrl.hasPrefix("https://checkout.example.test/"), "unexpected trial URL")

        let enrolled = try await client.enroll(licenseKey: "MATCH-1234", deviceLabel: "MacBook", now: transport.serverNow)
        try check(enrolled.state == .activeFresh, "expected activeFresh on enroll")

        transport.behavior = .unsignedForbidden
        do {
            _ = try await client.refresh(now: transport.serverNow + 90_000)
            throw VerifyError("expected transport error on unsigned 403")
        } catch let LeaseClientError.transport(err) {
            try check(err.kind == .licenseNotEligible, "unexpected transport kind")
        }
        let grace = await client.status(now: transport.serverNow + 90_000, refreshOutcome: .retryableFailure)
        try check(grace.state == .offlineGrace, "expected offlineGrace after unsigned 403")

        transport.behavior = .wrongNonceForbidden
        do {
            _ = try await client.refresh(now: transport.serverNow + 90_050)
            throw VerifyError("expected transport error on wrong-nonce 403")
        } catch is LeaseClientError {}
        let stillGrace = await client.status(now: transport.serverNow + 90_050, refreshOutcome: .retryableFailure)
        try check(stillGrace.state == .offlineGrace, "expected offlineGrace after wrong-nonce 403")

        transport.behavior = .signedForbidden
        let revoked = try await client.refresh(now: transport.serverNow + 90_100)
        try check(revoked.state == .revoked, "expected revoked on signed matching-nonce 403")
        try check(revoked.revocationReason == "license_not_eligible", "unexpected revocation reason")
        let offlineRevoked = await client.status(now: transport.serverNow + 90_200, refreshOutcome: .retryableFailure)
        try check(offlineRevoked.state == .revoked, "expected durable revoked offline")
        print("PASS signed_nonced_revocation_vs_offline_grace")

        // 5. migration_assistant_seat_warnings_updater_headers_and_watermark
        let transport2 = MockTransport(signingKey: key)
        transport2.enrollEvicted = ["Old iMac"]
        transport2.seatOverLimit = true
        let sharedStore = InMemorySecretStore()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("appseats-swift-wm-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let watermark = FileWatermarkStore(fileURL: tempDir.appendingPathComponent("wm.json"))

        let oldMac = try LeaseClient(
            config: config,
            store: sharedStore,
            transport: transport2,
            watermark: watermark,
            deviceRefOverride: deviceA
        )
        let oldEnrolled = try await oldMac.enroll(licenseKey: "MATCH-1234", deviceLabel: "Old Mac", now: transport2.serverNow)
        try check(oldEnrolled.seatOverLimit, "expected seatOverLimit")
        try check(oldEnrolled.evictedDevices == ["Old iMac"], "expected evictedDevices")

        let headers = try await oldMac.updaterAuthHeaders()
        try check(headers["Authorization"]?.hasPrefix("Bearer ") == true, "missing Bearer header")
        try check(headers["X-AppSeats-Device"] == deviceA, "missing device header")

        let newMac = try LeaseClient(
            config: config,
            store: sharedStore,
            transport: transport2,
            watermark: watermark,
            deviceRefOverride: deviceB
        )
        let mig = await newMac.status(now: transport2.serverNow + 100)
        try check(mig.state == .migrationRequired, "expected migrationRequired")
        try check(mig.diagnostic == .wrongDevice, "expected wrongDevice diagnostic")

        let transferred = try await newMac.transferCurrentDevice(deviceLabel: "New M4 MacBook", now: transport2.serverNow + 1_000)
        try check(transferred.state == .activeFresh, "expected activeFresh after transfer")
        try check(transferred.deviceRef == deviceB, "expected new deviceRef binding")

        let day10 = await newMac.status(now: transport2.serverNow + 864_000, refreshOutcome: .retryableFailure)
        try check(day10.state == .offlineGrace, "expected offlineGrace at day 10")

        let rollback = await newMac.status(now: transport2.serverNow + 172_800, refreshOutcome: .notAttempted)
        try check(rollback.state == .verificationRequired, "expected verificationRequired on clock rollback")
        try check(rollback.diagnostic == .clockRollback, "expected clockRollback diagnostic")
        print("PASS migration_assistant_seat_warnings_updater_headers_and_watermark")

        // 6. cardless_trial_and_legacy_lemonsqueezy_silent_upgrade
        let cardlessClient = try LeaseClient(
            config: config,
            store: InMemorySecretStore(),
            transport: transport2,
            deviceRefOverride: deviceA
        )
        let cardlessSnap = try await cardlessClient.startCardlessTrial(deviceLabel: "MacBook", now: transport2.serverNow)
        try check(cardlessSnap.state == .activeFresh, "expected activeFresh for cardless trial")

        let suiteName = "io.appseats.verify.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { UserDefaults.standard.removePersistentDomain(forName: suiteName) }
        defaults.set("38b1460a-5104-4067-a91d-77b872934d51", forKey: "ls_license_key")
        defaults.set("47596ad9-a811-4ebf-ac8a-03fc7b6d2a17", forKey: "ls_instance_id")

        let legacyClient = try LeaseClient(
            config: config,
            store: InMemorySecretStore(),
            transport: transport2,
            deviceRefOverride: deviceA
        )
        let upgraded = try await legacyClient.migrateLegacyUserDefaultsIfNeeded(
            suiteName: suiteName,
            licenseKeyDefaultsKey: "ls_license_key",
            instanceIdDefaultsKey: "ls_instance_id",
            deviceLabel: "Upgraded Mac",
            now: transport2.serverNow
        )
        try check(upgraded?.state == .activeFresh, "expected silent upgrade to activeFresh")
        try check(transport2.lastEnrolledLegacyInstanceId == "47596ad9-a811-4ebf-ac8a-03fc7b6d2a17", "expected legacyInstanceId to forward")
        try check(defaults.string(forKey: "ls_license_key") == nil, "expected legacy license key cleaned from UserDefaults")
        print("PASS cardless_trial_and_legacy_lemonsqueezy_silent_upgrade")

        // 7. self_serve_device_list_and_deactivate
        let listed = try await legacyClient.listDevices()
        try check(listed.count == 2, "expected 2 active devices")
        let remaining = try await legacyClient.deactivateDevice(activationRef: "act:old")
        try check(remaining.count == 1 && remaining[0].isCurrentDevice, "expected only current device remaining")
        print("PASS self_serve_device_list_and_deactivate")

        // 8. refresh_keeps_rotated_credential_when_lease_fails_verification
        let rotKey = Curve25519.Signing.PrivateKey()
        let rotTransport = MockTransport(signingKey: rotKey)
        let rotClient = try LeaseClient(
            config: LicenseClientConfig(
                issuer: "https://licenses.example.test",
                audience: "matchline",
                productNamespace: "matchline",
                trustedKeys: [TrustedKey(kid: rotTransport.kid, publicKey: rotKey.publicKey.rawRepresentation)],
                knownEntitlements: ["pro"]
            ),
            store: InMemorySecretStore(),
            transport: rotTransport,
            deviceRefOverride: deviceA
        )
        _ = try await rotClient.enroll(licenseKey: "MATCH-1234", deviceLabel: "MacBook", now: rotTransport.serverNow)
        rotTransport.behavior = .rotatesButLeaseUnverifiable
        var sawVerificationError = false
        do {
            _ = try await rotClient.refresh(now: rotTransport.serverNow + 90_000)
        } catch LeaseClientError.verification {
            sawVerificationError = true
        }
        try check(sawVerificationError, "expected the unverifiable lease to be rejected")
        let afterFailure = await rotClient.status(now: rotTransport.serverNow + 90_000, refreshOutcome: .retryableFailure)
        try check(afterFailure.state != .revoked, "expected the old lease to stay in place")
        rotTransport.behavior = .ok
        _ = try await rotClient.refresh(now: rotTransport.serverNow + 90_000)
        try check(
            rotTransport.lastRefreshCredential == String(repeating: "D", count: 43),
            "expected the next refresh to use the rotated credential"
        )
        print("PASS refresh_keeps_rotated_credential_when_lease_fails_verification")

        print("AppSeatsVerify: 8/8 checks passed")
    }
}
