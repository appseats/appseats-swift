#if canImport(XCTest)
import CryptoKit
import Foundation
import XCTest
@testable import AppSeats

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
        LeaseResponse(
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
        []
    }

    func deactivateDevice(
        refreshCredential: String,
        deviceRef: String,
        targetActivationRef: String
    ) async throws -> [ActivatedDevice] {
        []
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

final class AppSeatsTests: XCTestCase {
    private static let deviceA = "device:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private static let deviceB = "device:v1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

    private func loadConformanceFixture() throws -> ConformanceFixture {
        let testFile = URL(fileURLWithPath: #filePath)
        let repoRoot = testFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let fixtureURL = repoRoot.appendingPathComponent("fixtures/conformance-v1.json")
        let data = try Data(contentsOf: fixtureURL)
        return try JSONDecoder().decode(ConformanceFixture.self, from: data)
    }

    func testVerifiesSharedConformanceFixtureVectors() throws {
        let fixture = try loadConformanceFixture()

        let derived = try DeviceIdentity.deriveDeviceRef(
            domain: fixture.deviceDerivation.domain,
            productNamespace: fixture.deviceDerivation.productNamespace,
            platformUUID: fixture.deviceDerivation.platformUuid
        )
        XCTAssertEqual(derived, fixture.deviceDerivation.expectedDeviceRef)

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
        XCTAssertEqual(verified.claims, fixture.claims)
        XCTAssertEqual(verified.signingKeyId, fixture.kid)

        let revocation = try verifier.verifyRevocation(
            fixture.revocation.compactToken,
            expectedNonce: fixture.revocation.nonce,
            now: fixture.revocation.claims.iat + 10
        )
        XCTAssertEqual(revocation, fixture.revocation.claims)

        XCTAssertThrowsError(
            try verifier.verifyRevocation(
                fixture.revocation.compactToken,
                expectedNonce: "wrong-nonce",
                now: fixture.revocation.claims.iat + 10
            )
        ) { error in
            XCTAssertEqual(error as? LeaseVerificationError, .wrongNonceBinding)
        }
    }

    func testCurrentMacDeviceIdentityIsDeterministicAndScoped() throws {
        let d1 = try DeviceIdentity.currentDeviceRef(productNamespace: "matchline")
        let d2 = try DeviceIdentity.currentDeviceRef(productNamespace: "matchline")
        let other = try DeviceIdentity.currentDeviceRef(productNamespace: "quickclip")

        XCTAssertTrue(d1.hasPrefix("device:v1:"))
        XCTAssertEqual(d1, d2)
        XCTAssertNotEqual(d1, other)
    }

    func testRejectsTamperedTokenAndDuplicateKeys() throws {
        let fixture = try loadConformanceFixture()
        let policy = try LeasePolicy(
            issuer: fixture.claims.iss,
            audience: fixture.claims.aud,
            deviceRef: fixture.claims.device,
            jwsType: fixture.typ
        )
        let verifier = try LeaseVerifier(
            policy: policy,
            trustedKeys: [try TrustedKey(kid: fixture.kid, base64URLPublicKey: fixture.publicKeyB64url)]
        )

        var tampered = Array(fixture.compactLease)
        tampered[tampered.count - 2] = tampered[tampered.count - 2] == "A" ? "B" : "A"
        XCTAssertThrowsError(try verifier.verify(String(tampered), now: fixture.claims.iat + 60)) { err in
            XCTAssertEqual(err as? LeaseVerificationError, .invalidSignature)
        }

        let dupHeader = base64URLEncode(Data(#"{"alg":"EdDSA","alg":"none","kid":"k_test_2026_01","typ":"appseats-lease+jwt"}"#.utf8))
        let parts = fixture.compactLease.split(separator: ".")
        let dupToken = "\(dupHeader).\(parts[1]).\(parts[2])"
        XCTAssertThrowsError(try verifier.verify(dupToken, now: fixture.claims.iat + 60)) { err in
            XCTAssertEqual(err as? LeaseVerificationError, .malformedToken)
        }
    }

    func testClientRevocationRequiresSignedMatchingNonce() async throws {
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
            deviceRefOverride: Self.deviceA
        )

        let enrolled = try await client.enroll(licenseKey: "MATCH-1234", deviceLabel: "MacBook", now: transport.serverNow)
        XCTAssertEqual(enrolled.state, .activeFresh)

        // Unsigned 403 -> offline grace, not revoked
        transport.behavior = .unsignedForbidden
        do {
            _ = try await client.refresh(now: transport.serverNow + 90_000)
            XCTFail("expected transport error")
        } catch let LeaseClientError.transport(err) {
            XCTAssertEqual(err.kind, .licenseNotEligible)
        }
        let grace = await client.status(now: transport.serverNow + 90_000, refreshOutcome: .retryableFailure)
        XCTAssertEqual(grace.state, .offlineGrace)

        // Signed 403 with wrong nonce -> offline grace
        transport.behavior = .wrongNonceForbidden
        do {
            _ = try await client.refresh(now: transport.serverNow + 90_050)
            XCTFail("expected transport error")
        } catch {}
        let stillGrace = await client.status(now: transport.serverNow + 90_050, refreshOutcome: .retryableFailure)
        XCTAssertEqual(stillGrace.state, .offlineGrace)

        // Signed 403 with matching client nonce -> durable Revoked
        transport.behavior = .signedForbidden
        let revoked = try await client.refresh(now: transport.serverNow + 90_100)
        XCTAssertEqual(revoked.state, .revoked)
        XCTAssertEqual(revoked.revocationReason, "license_not_eligible")

        let offlineRevoked = await client.status(now: transport.serverNow + 90_200, refreshOutcome: .retryableFailure)
        XCTAssertEqual(offlineRevoked.state, .revoked)
    }

    func testRefreshKeepsRotatedCredentialWhenNewLeaseFailsVerification() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let transport = MockTransport(signingKey: key)
        let config = LicenseClientConfig(
            issuer: "https://licenses.example.test",
            audience: "matchline",
            productNamespace: "matchline",
            trustedKeys: [TrustedKey(kid: transport.kid, publicKey: key.publicKey.rawRepresentation)],
            knownEntitlements: ["pro"]
        )
        let client = try LeaseClient(
            config: config,
            store: InMemorySecretStore(),
            transport: transport,
            deviceRefOverride: Self.deviceA
        )
        _ = try await client.enroll(licenseKey: "MATCH-1234", deviceLabel: "MacBook", now: transport.serverNow)

        transport.behavior = .rotatesButLeaseUnverifiable
        do {
            _ = try await client.refresh(now: transport.serverNow + 90_000)
            XCTFail("expected a verification error")
        } catch LeaseClientError.verification {}

        let stillLicensed = await client.status(now: transport.serverNow + 90_000, refreshOutcome: .retryableFailure)
        XCTAssertNotEqual(stillLicensed.state, .revoked)

        transport.behavior = .ok
        _ = try await client.refresh(now: transport.serverNow + 90_000)
        XCTAssertEqual(transport.lastRefreshCredential, String(repeating: "D", count: 43))
    }

    func testMigrationAssistantWrongDeviceTransfersAndSeatWarningsAndWatermark() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let transport = MockTransport(signingKey: key)
        transport.enrollEvicted = ["Old iMac"]
        transport.seatOverLimit = true
        let sharedStore = InMemorySecretStore()

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("appseats-swift-wm-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let watermark = FileWatermarkStore(fileURL: tempDir.appendingPathComponent("wm.json"))

        let config = LicenseClientConfig(
            issuer: "https://licenses.example.test",
            audience: "matchline",
            productNamespace: "matchline",
            trustedKeys: [TrustedKey(kid: transport.kid, publicKey: key.publicKey.rawRepresentation)],
            knownEntitlements: ["pro"]
        )

        let oldMac = try LeaseClient(
            config: config,
            store: sharedStore,
            transport: transport,
            watermark: watermark,
            deviceRefOverride: Self.deviceA
        )
        let enrolled = try await oldMac.enroll(licenseKey: "MATCH-1234", deviceLabel: "Old Mac", now: transport.serverNow)
        XCTAssertTrue(enrolled.seatOverLimit)
        XCTAssertEqual(enrolled.evictedDevices, ["Old iMac"])

        let headers = try await oldMac.updaterAuthHeaders()
        XCTAssertTrue(headers["Authorization"]?.hasPrefix("Bearer ") == true)
        XCTAssertEqual(headers["X-AppSeats-Device"], Self.deviceA)

        // Migration Assistant restored store onto Device B
        let newMac = try LeaseClient(
            config: config,
            store: sharedStore,
            transport: transport,
            watermark: watermark,
            deviceRefOverride: Self.deviceB
        )
        let mig = await newMac.status(now: transport.serverNow + 100)
        XCTAssertEqual(mig.state, .migrationRequired)
        XCTAssertEqual(mig.diagnostic, .wrongDevice)

        let transferred = try await newMac.transferCurrentDevice(deviceLabel: "New M4 MacBook", now: transport.serverNow + 1_000)
        XCTAssertEqual(transferred.state, .activeFresh)
        XCTAssertEqual(transferred.deviceRef, Self.deviceB)

        // Advance time and persist watermark, then simulate clock rollback
        let day10 = await newMac.status(now: transport.serverNow + 864_000, refreshOutcome: .retryableFailure)
        XCTAssertEqual(day10.state, .offlineGrace)

        let rollback = await newMac.status(now: transport.serverNow + 172_800, refreshOutcome: .notAttempted)
        XCTAssertEqual(rollback.state, .verificationRequired)
        XCTAssertEqual(rollback.diagnostic, .clockRollback)
    }

    func testAppSeatsConfigJSONDecodingAndPerpetualOfflineFallback() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pubB64 = key.publicKey.rawRepresentation
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        let json = """
        {
          "version": 1,
          "workspace": "silouan-builds",
          "product": "typecrate",
          "product_id": "product:typecrate-desktop",
          "issuer": "https://appseats.com/v1/t/silouan-builds",
          "audience": "typecrate",
          "endpoint": "https://appseats.com/v1/t/silouan-builds/typecrate",
          "portal_url": "https://appseats.com/portal/silouan-builds/typecrate",
          "key_prefix": "TYPE",
          "policy": {
            "purchase_model": "perpetual",
            "perpetual_updates_days": 365,
            "trial_mode": "cardless",
            "trial_duration_days": 14,
            "trial_activation_limit": 1,
            "seat_limit_mode": "evict_oldest",
            "paid_activation_limit": 2,
            "entitlements": ["pro"]
          },
          "client": {
            "product_namespace": "app.silouan-builds.typecrate",
            "keychain_service": "app.silouan-builds.typecrate",
            "allowed_portal_hosts": ["appseats.com"],
            "perpetual_offline_fallback": true
          },
          "trusted_keys": [
            {
              "kid": "k_2612_a4f9c2",
              "algorithm": "EdDSA",
              "public_key_b64url": "\(pubB64)"
            }
          ]
        }
        """

        let parsed = try AppSeatsConfig.fromJSONData(Data(json.utf8))
        let clientConfig = try parsed.toClientConfig()
        XCTAssertEqual(clientConfig.audience, "typecrate")
        XCTAssertEqual(clientConfig.knownEntitlements, ["pro"])
        XCTAssertTrue(clientConfig.perpetualOfflineFallback)
        XCTAssertEqual(clientConfig.trustedKeys.first?.kid, "k_2612_a4f9c2")
    }

    func testParseActivationDeepLink() {
        XCTAssertEqual(
            LeaseClient.parseActivationDeepLink(URL(string: "typecrate://activate?key=TYPE-1234-ABCD")!),
            "TYPE-1234-ABCD"
        )
        XCTAssertEqual(
            LeaseClient.parseActivationDeepLink(URL(string: "https://appseats.com/activate/TC-9999-AAAA")!),
            "TC-9999-AAAA"
        )
        XCTAssertNil(
            LeaseClient.parseActivationDeepLink(URL(string: "typecrate://open?file=doc.md")!)
        )
    }
}
#endif
