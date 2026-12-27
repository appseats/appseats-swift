import Foundation
import Security

public enum LicenseDiagnostic: String, Codable, Equatable, Sendable {
    case none
    case clockRollback = "clock_rollback"
    case corruptState = "corrupt_state"
    case wrongDevice = "wrong_device"
    case untrustedKey = "untrusted_key"
    case releaseIneligible = "release_ineligible"
}

public enum TransportErrorKind: Equatable, Sendable {
    case unavailable
    case invalidInput
    case invalidResponse
    case unauthorized
    case licenseNotEligible
    case deviceLimitReached
    case trialAlreadyClaimed
    case rateLimited
    case serverError
}

public struct TransportError: Error, Equatable, Sendable {
    public let kind: TransportErrorKind
    public let message: String
    public let revocationToken: String?

    public init(kind: TransportErrorKind, message: String, revocationToken: String? = nil) {
        self.kind = kind
        self.message = message
        self.revocationToken = revocationToken
    }
}

public enum LeaseClientError: Error, Equatable, Sendable {
    case invalidConfiguration(String)
    case notEnrolled
    case migrationNotApplicable
    case revoked
    case deviceIdentity(DeviceIdentityError)
    case verification(LeaseVerificationError)
    case store(StoreError)
    case transport(TransportError)
}

public struct LeaseResponse: Codable, Equatable, Sendable {
    public let schema: Int
    public let lease: String
    public let refreshCredential: String
    public let evictedDevices: [String]

    enum CodingKeys: String, CodingKey {
        case schema
        case lease
        case refreshCredential
        case evictedDevices
    }

    public init(
        schema: Int = 1,
        lease: String,
        refreshCredential: String,
        evictedDevices: [String] = []
    ) {
        self.schema = schema
        self.lease = lease
        self.refreshCredential = refreshCredential
        self.evictedDevices = evictedDevices
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schema = try c.decode(Int.self, forKey: .schema)
        lease = try c.decode(String.self, forKey: .lease)
        refreshCredential = try c.decode(String.self, forKey: .refreshCredential)
        evictedDevices = try c.decodeIfPresent([String].self, forKey: .evictedDevices) ?? []
    }
}

public enum TrialEligibilityStatus: String, Codable, Equatable, Sendable {
    case available
    case consumed
}

public struct TrialEligibilityResponse: Codable, Equatable, Sendable {
    public let schema: Int
    public let status: TrialEligibilityStatus

    public init(schema: Int = 1, status: TrialEligibilityStatus) {
        self.schema = schema
        self.status = status
    }
}

public struct TrialCheckoutResponse: Codable, Equatable, Sendable {
    public let schema: Int
    public let checkoutUrl: String
    public let expiresAt: Int64

    public init(schema: Int = 1, checkoutUrl: String, expiresAt: Int64) {
        self.schema = schema
        self.checkoutUrl = checkoutUrl
        self.expiresAt = expiresAt
    }
}

public struct PortalSession: Codable, Equatable, Sendable {
    public let schema: Int
    public let portalUrl: String
    public let expiresAt: Int64

    public init(schema: Int = 1, portalUrl: String, expiresAt: Int64) {
        self.schema = schema
        self.portalUrl = portalUrl
        self.expiresAt = expiresAt
    }
}

public struct ShareInviteView: Codable, Equatable, Sendable {
    public let inviteId: String
    public let code: String
    public let campaignId: String
    public let campaignName: String
    public let friendRewardType: String
    public let referrerRewardType: String
    public let shareUrl: String
    public let reusable: Bool
    public let maxUses: Int
    public let usesCount: Int
    public let status: String
    public let claimedByEmail: String?
    public let expiresAt: Int64?
    public let createdAt: Int64
}

public struct ShareRewardsSummary: Codable, Equatable, Sendable {
    public let pendingCount: Int
    public let approvedCount: Int
    public let appliedCount: Int
    public let paidCount: Int
    public let pendingCommissionCents: Int64
    public let approvedCommissionCents: Int64
    public let paidCommissionCents: Int64
    public let currency: String
}

public struct ShareSummary: Codable, Equatable, Sendable {
    public let schema: Int
    public let invites: [ShareInviteView]
    public let rewards: ShareRewardsSummary
}

public struct ActivatedDevice: Codable, Equatable, Sendable {
    public let activationRef: String
    public let deviceLabel: String
    public let isCurrentDevice: Bool
    public let seatOverLimit: Bool
    public let createdAt: Int64

    public init(
        activationRef: String,
        deviceLabel: String,
        isCurrentDevice: Bool,
        seatOverLimit: Bool,
        createdAt: Int64
    ) {
        self.activationRef = activationRef
        self.deviceLabel = deviceLabel
        self.isCurrentDevice = isCurrentDevice
        self.seatOverLimit = seatOverLimit
        self.createdAt = createdAt
    }
}

public enum TrialCheckoutPlan: String, Codable, Sendable {
    case monthly
    case annual
}

public protocol LeaseTransport: Sendable {
    func enroll(
        licenseKey: String,
        deviceRef: String,
        deviceLabel: String,
        trialAttempt: String?,
        legacyInstanceId: String?
    ) async throws -> LeaseResponse

    func startCardlessTrial(
        deviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse

    func refresh(
        refreshCredential: String,
        deviceRef: String,
        nonce: String
    ) async throws -> LeaseResponse

    func transfer(
        refreshCredential: String,
        previousDeviceRef: String,
        newDeviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse

    func deactivate(refreshCredential: String, deviceRef: String) async throws

    func checkTrialEligibility(deviceRef: String) async throws -> TrialEligibilityResponse

    func createTrialCheckout(
        plan: TrialCheckoutPlan,
        deviceRef: String,
        trialAttempt: String
    ) async throws -> TrialCheckoutResponse

    func createPortalSession(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> PortalSession

    func listDevices(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> [ActivatedDevice]

    func deactivateDevice(
        refreshCredential: String,
        deviceRef: String,
        targetActivationRef: String
    ) async throws -> [ActivatedDevice]

    func shareSummary(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> ShareSummary

    func createShareInvite(
        refreshCredential: String,
        deviceRef: String,
        campaignId: String?
    ) async throws -> ShareInviteView
}

public extension LeaseTransport {
    func shareSummary(
        refreshCredential _: String,
        deviceRef _: String
    ) async throws -> ShareSummary {
        throw TransportError(kind: .unavailable, message: "share campaigns are not configured on this transport")
    }

    func createShareInvite(
        refreshCredential _: String,
        deviceRef _: String,
        campaignId _: String?
    ) async throws -> ShareInviteView {
        throw TransportError(kind: .unavailable, message: "share campaigns are not configured on this transport")
    }
}

public final class HTTPLeaseTransport: LeaseTransport, Sendable {
    public let baseURL: URL
    private let session: URLSession

    public init(baseURL: URL, timeoutInterval: TimeInterval = 15) {
        let normalized = baseURL.absoluteString.hasSuffix("/")
            ? baseURL
            : URL(string: "\(baseURL.absoluteString)/") ?? baseURL
        self.baseURL = normalized
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutInterval
        config.timeoutIntervalForResource = timeoutInterval
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: config)
    }

    public func enroll(
        licenseKey: String,
        deviceRef: String,
        deviceLabel: String,
        trialAttempt: String?,
        legacyInstanceId: String? = nil
    ) async throws -> LeaseResponse {
        struct Payload: Encodable {
            let licenseKey: String
            let deviceRef: String
            let deviceLabel: String
            let trialAttempt: String?
            let legacyInstanceId: String?
        }
        return try await post(
            path: "enroll",
            body: Payload(
                licenseKey: licenseKey,
                deviceRef: deviceRef,
                deviceLabel: deviceLabel,
                trialAttempt: trialAttempt,
                legacyInstanceId: legacyInstanceId
            )
        )
    }

    public func startCardlessTrial(
        deviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse {
        struct Payload: Encodable {
            let deviceRef: String
            let deviceLabel: String
        }
        return try await post(
            path: "trial/start",
            body: Payload(deviceRef: deviceRef, deviceLabel: deviceLabel)
        )
    }

    public func refresh(
        refreshCredential: String,
        deviceRef: String,
        nonce: String
    ) async throws -> LeaseResponse {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
            let nonce: String
        }
        return try await post(
            path: "refresh",
            body: Payload(refreshCredential: refreshCredential, deviceRef: deviceRef, nonce: nonce)
        )
    }

    public func transfer(
        refreshCredential: String,
        previousDeviceRef: String,
        newDeviceRef: String,
        deviceLabel: String
    ) async throws -> LeaseResponse {
        struct Payload: Encodable {
            let refreshCredential: String
            let previousDeviceRef: String
            let newDeviceRef: String
            let deviceLabel: String
        }
        return try await post(
            path: "transfer",
            body: Payload(
                refreshCredential: refreshCredential,
                previousDeviceRef: previousDeviceRef,
                newDeviceRef: newDeviceRef,
                deviceLabel: deviceLabel
            )
        )
    }

    public func deactivate(refreshCredential: String, deviceRef: String) async throws {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
        }
        struct Response: Decodable {
            let deactivated: Bool
        }
        let _: Response = try await post(
            path: "deactivate",
            body: Payload(refreshCredential: refreshCredential, deviceRef: deviceRef)
        )
    }

    public func checkTrialEligibility(deviceRef: String) async throws -> TrialEligibilityResponse {
        struct Payload: Encodable {
            let deviceRef: String
        }
        return try await post(
            path: "trial/eligibility",
            body: Payload(deviceRef: deviceRef)
        )
    }

    public func createTrialCheckout(
        plan: TrialCheckoutPlan,
        deviceRef: String,
        trialAttempt: String
    ) async throws -> TrialCheckoutResponse {
        struct Payload: Encodable {
            let deviceRef: String
            let trialAttempt: String
            let plan: TrialCheckoutPlan
        }
        return try await post(
            path: "trial/checkout",
            body: Payload(deviceRef: deviceRef, trialAttempt: trialAttempt, plan: plan)
        )
    }

    public func createPortalSession(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> PortalSession {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
        }
        return try await post(
            path: "portal",
            body: Payload(refreshCredential: refreshCredential, deviceRef: deviceRef)
        )
    }

    public func listDevices(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> [ActivatedDevice] {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
        }
        struct Response: Decodable {
            let schema: Int
            let devices: [ActivatedDevice]
        }
        let res: Response = try await post(
            path: "devices/list",
            body: Payload(refreshCredential: refreshCredential, deviceRef: deviceRef)
        )
        return res.devices
    }

    public func deactivateDevice(
        refreshCredential: String,
        deviceRef: String,
        targetActivationRef: String
    ) async throws -> [ActivatedDevice] {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
            let targetActivationRef: String
        }
        struct Response: Decodable {
            let schema: Int
            let deactivated: Bool
            let devices: [ActivatedDevice]
        }
        let res: Response = try await post(
            path: "devices/deactivate",
            body: Payload(
                refreshCredential: refreshCredential,
                deviceRef: deviceRef,
                targetActivationRef: targetActivationRef
            )
        )
        return res.devices
    }

    public func shareSummary(
        refreshCredential: String,
        deviceRef: String
    ) async throws -> ShareSummary {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
        }
        return try await post(
            path: "invites/summary",
            body: Payload(refreshCredential: refreshCredential, deviceRef: deviceRef)
        )
    }

    public func createShareInvite(
        refreshCredential: String,
        deviceRef: String,
        campaignId: String? = nil
    ) async throws -> ShareInviteView {
        struct Payload: Encodable {
            let refreshCredential: String
            let deviceRef: String
            let campaignId: String?
        }
        struct Response: Decodable {
            let schema: Int
            let invite: ShareInviteView
        }
        let res: Response = try await post(
            path: "invites/create",
            body: Payload(
                refreshCredential: refreshCredential,
                deviceRef: deviceRef,
                campaignId: campaignId
            )
        )
        return res.invite
    }

    private func post<Req: Encodable, Res: Decodable>(path: String, body: Req) async throws -> Res {
        guard let url = URL(string: path, relativeTo: baseURL) else {
            throw TransportError(kind: .invalidInput, message: "invalid endpoint path")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try JSONEncoder().encode(body)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw TransportError(kind: .unavailable, message: error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw TransportError(kind: .invalidResponse, message: "missing HTTP response")
        }
        guard data.count <= 256 * 1024 else {
            throw TransportError(kind: .invalidResponse, message: "response body exceeded limit")
        }

        if (200...299).contains(http.statusCode) {
            do {
                return try JSONDecoder().decode(Res.self, from: data)
            } catch {
                throw TransportError(kind: .invalidResponse, message: "invalid JSON response")
            }
        }

        let decoded = try? JSONDecoder().decode(PublicErrorResponse.self, from: data)
        let code = decoded?.error
        let kind: TransportErrorKind = switch (http.statusCode, code) {
        case (400, _), (422, _):
            .invalidInput
        case (401, _):
            .unauthorized
        case (403, _):
            .licenseNotEligible
        case (409, "device_limit_reached"):
            .deviceLimitReached
        case (409, "trial_already_claimed"), (409, "trial_device_already_used"):
            .trialAlreadyClaimed
        case (409, _):
            .licenseNotEligible
        case (429, _):
            .rateLimited
        default:
            .serverError
        }

        throw TransportError(
            kind: kind,
            message: code ?? "HTTP \(http.statusCode)",
            revocationToken: decoded?.revocationToken
        )
    }
}

public struct LicenseClientConfig: Sendable {
    public var issuer: String
    public var audience: String
    public var productNamespace: String
    public var deviceDomain: String
    public var jwsType: String
    public var trustedKeys: [TrustedKey]
    public var knownEntitlements: Set<String>
    public var maxLeaseLifetimeSeconds: Int64
    public var clockToleranceSeconds: Int64
    public var releaseEligibleAt: Int64?
    public var perpetualOfflineFallback: Bool

    public init(
        issuer: String,
        audience: String,
        productNamespace: String,
        deviceDomain: String = DeviceIdentity.defaultDomain,
        jwsType: String = AppSeatsConstants.defaultLeaseJWSType,
        trustedKeys: [TrustedKey],
        knownEntitlements: Set<String> = [],
        maxLeaseLifetimeSeconds: Int64 = AppSeatsConstants.defaultMaxLeaseLifetimeSeconds,
        clockToleranceSeconds: Int64 = AppSeatsConstants.defaultClockToleranceSeconds,
        releaseEligibleAt: Int64? = nil,
        perpetualOfflineFallback: Bool = false
    ) {
        self.issuer = issuer
        self.audience = audience
        self.productNamespace = productNamespace
        self.deviceDomain = deviceDomain
        self.jwsType = jwsType
        self.trustedKeys = trustedKeys
        self.knownEntitlements = knownEntitlements
        self.maxLeaseLifetimeSeconds = maxLeaseLifetimeSeconds
        self.clockToleranceSeconds = clockToleranceSeconds
        self.releaseEligibleAt = releaseEligibleAt
        self.perpetualOfflineFallback = perpetualOfflineFallback
    }
}

public struct LicenseSnapshot: Equatable, Sendable {
    public let state: LicenseState
    public let basis: EntitlementBasis?
    public let commercialStatus: CommercialStatus?
    public let plan: String?
    public let entitlements: [String]
    public let refreshAfter: Int64?
    public let hardExpiry: Int64?
    public let updatesThrough: Int64?
    public let seatOverLimit: Bool
    public let evictedDevices: [String]
    public let revocationReason: String?
    public let diagnostic: LicenseDiagnostic
    public let deviceRef: String

    public var isActive: Bool {
        state == .activeFresh || state == .activeRefreshDue || state == .offlineGrace
    }

    public func hasEntitlement(_ entitlement: String) -> Bool {
        isActive && entitlements.contains(entitlement)
    }

    static func notEnrolled(deviceRef: String, diagnostic: LicenseDiagnostic) -> LicenseSnapshot {
        LicenseSnapshot(
            state: .notEnrolled,
            basis: nil,
            commercialStatus: nil,
            plan: nil,
            entitlements: [],
            refreshAfter: nil,
            hardExpiry: nil,
            updatesThrough: nil,
            seatOverLimit: false,
            evictedDevices: [],
            revocationReason: nil,
            diagnostic: diagnostic,
            deviceRef: deviceRef
        )
    }

    static func stateWithDiagnostic(
        _ state: LicenseState,
        deviceRef: String,
        diagnostic: LicenseDiagnostic
    ) -> LicenseSnapshot {
        LicenseSnapshot(
            state: state,
            basis: nil,
            commercialStatus: nil,
            plan: nil,
            entitlements: [],
            refreshAfter: nil,
            hardExpiry: nil,
            updatesThrough: nil,
            seatOverLimit: false,
            evictedDevices: [],
            revocationReason: nil,
            diagnostic: diagnostic,
            deviceRef: deviceRef
        )
    }

    static func revoked(deviceRef: String, reason: String) -> LicenseSnapshot {
        LicenseSnapshot(
            state: .revoked,
            basis: nil,
            commercialStatus: .revoked,
            plan: nil,
            entitlements: [],
            refreshAfter: nil,
            hardExpiry: nil,
            updatesThrough: nil,
            seatOverLimit: false,
            evictedDevices: [],
            revocationReason: reason,
            diagnostic: .none,
            deviceRef: deviceRef
        )
    }

    static func fromVerified(
        _ lease: VerifiedLease,
        state: LicenseState,
        deviceRef: String,
        diagnostic: LicenseDiagnostic,
        evictedDevices: [String]
    ) -> LicenseSnapshot {
        LicenseSnapshot(
            state: state,
            basis: lease.claims.basis,
            commercialStatus: lease.claims.commercialStatus,
            plan: lease.claims.plan,
            entitlements: lease.claims.entitlements,
            refreshAfter: lease.claims.refreshAfter,
            hardExpiry: lease.claims.exp,
            updatesThrough: lease.claims.updatesThrough,
            seatOverLimit: lease.claims.seatOverLimit,
            evictedDevices: evictedDevices,
            revocationReason: nil,
            diagnostic: diagnostic,
            deviceRef: deviceRef
        )
    }
}

private struct StoredSession: Codable {
    let compactLease: String
    let refreshCredential: String
}

private struct RevocationRecord: Codable {
    let reason: String
    let observedAt: Int64
    let sourceJti: String?
}

private struct StoredState: Codable {
    var schema: Int
    var deviceRef: String
    var latestTrustedTime: Int64
    var session: StoredSession?
    var revoked: RevocationRecord?
    var pendingTrialAttempt: String?
    var offlineCertificate: String?
}

public actor LeaseClient {
    private let config: LicenseClientConfig
    private let deviceRef: String
    private let verifier: LeaseVerifier
    private let store: any SecretStore
    private let watermark: any WatermarkStore
    private let transport: any LeaseTransport

    public init(
        config: LicenseClientConfig,
        store: any SecretStore,
        transport: any LeaseTransport,
        watermark: any WatermarkStore = NoopWatermarkStore(),
        deviceRefOverride: String? = nil
    ) throws {
        let resolvedDeviceRef: String
        if let override = deviceRefOverride {
            resolvedDeviceRef = override
        } else {
            do {
                resolvedDeviceRef = try DeviceIdentity.currentDeviceRef(
                    domain: config.deviceDomain,
                    productNamespace: config.productNamespace
                )
            } catch let error as DeviceIdentityError {
                throw LeaseClientError.deviceIdentity(error)
            }
        }

        let policy: LeasePolicy
        let verifier: LeaseVerifier
        do {
            policy = try LeasePolicy(
                issuer: config.issuer,
                audience: config.audience,
                deviceRef: resolvedDeviceRef,
                jwsType: config.jwsType,
                maxLeaseLifetimeSeconds: config.maxLeaseLifetimeSeconds,
                clockToleranceSeconds: config.clockToleranceSeconds,
                knownEntitlements: config.knownEntitlements
            )
            verifier = try LeaseVerifier(policy: policy, trustedKeys: config.trustedKeys)
        } catch let error as LeaseVerificationError {
            throw LeaseClientError.verification(error)
        }

        self.config = config
        self.deviceRef = resolvedDeviceRef
        self.verifier = verifier
        self.store = store
        self.watermark = watermark
        self.transport = transport
    }

    public func currentDeviceRef() -> String {
        deviceRef
    }

    public func enroll(
        licenseKey: String,
        deviceLabel: String,
        legacyInstanceId: String? = nil,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot {
        let existing = try? readStoredState()
        let response: LeaseResponse
        do {
            response = try await transport.enroll(
                licenseKey: licenseKey,
                deviceRef: deviceRef,
                deviceLabel: deviceLabel,
                trialAttempt: existing?.pendingTrialAttempt,
                legacyInstanceId: legacyInstanceId
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
        return try persistResponse(response, now: now, keepPendingTrial: false)
    }

    public func startCardlessTrial(
        deviceLabel: String,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot {
        let response: LeaseResponse
        do {
            response = try await transport.startCardlessTrial(
                deviceRef: deviceRef,
                deviceLabel: deviceLabel
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
        return try persistResponse(response, now: now, keepPendingTrial: false)
    }

    /// Silently upgrades a shipped macOS app from legacy storage (e.g. Lemon Squeezy license_key + instance_id in UserDefaults)
    /// into a hardware-bound Ed25519 lease without showing a license prompt to existing paid customers.
    public func migrateLegacyUserDefaultsIfNeeded(
        suiteName: String? = nil,
        licenseKeyDefaultsKey: String,
        instanceIdDefaultsKey: String? = nil,
        deviceLabel: String,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot? {
        let current = status(now: now)
        guard current.state == .notEnrolled else {
            return nil
        }

        let initialDefaults = suiteName.flatMap { UserDefaults(suiteName: $0) } ?? .standard
        guard let legacyKey = initialDefaults.string(forKey: licenseKeyDefaultsKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !legacyKey.isEmpty else {
            return nil
        }
        let legacyInstanceId = instanceIdDefaultsKey
            .flatMap { initialDefaults.string(forKey: $0) }?
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let snapshot = try await enroll(
            licenseKey: legacyKey,
            deviceLabel: deviceLabel,
            legacyInstanceId: (legacyInstanceId?.isEmpty == false) ? legacyInstanceId : nil,
            now: now
        )

        let cleanupDefaults = suiteName.flatMap { UserDefaults(suiteName: $0) } ?? .standard
        cleanupDefaults.removeObject(forKey: licenseKeyDefaultsKey)
        if let instanceIdDefaultsKey {
            cleanupDefaults.removeObject(forKey: instanceIdDefaultsKey)
        }
        return snapshot
    }

    public func checkTrialEligibility() async throws -> TrialEligibilityStatus {
        do {
            return try await transport.checkTrialEligibility(deviceRef: deviceRef).status
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func startTrial(plan: TrialCheckoutPlan) async throws -> TrialCheckoutResponse {
        var state = (try? readStoredState()) ?? StoredState(
            schema: 1,
            deviceRef: deviceRef,
            latestTrustedTime: 0,
            session: nil,
            revoked: nil,
            pendingTrialAttempt: nil
        )
        let attempt: String
        if let existingAttempt = state.pendingTrialAttempt {
            attempt = existingAttempt
        } else {
            attempt = try generateRandomSecret(byteCount: 32)
            state.pendingTrialAttempt = attempt
            try writeStoredState(state)
        }

        do {
            return try await transport.createTrialCheckout(
                plan: plan,
                deviceRef: deviceRef,
                trialAttempt: attempt
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func refresh(
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot {
        var state = try requireStoredState()
        guard state.deviceRef == deviceRef else {
            throw LeaseClientError.migrationNotApplicable
        }
        if state.revoked != nil {
            throw LeaseClientError.revoked
        }
        guard let session = state.session else {
            throw LeaseClientError.notEnrolled
        }

        let nonce = try generateNonce()
        do {
            let response = try await transport.refresh(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef,
                nonce: nonce
            )
            var unverified = state
            unverified.session = StoredSession(
                compactLease: session.compactLease,
                refreshCredential: response.refreshCredential
            )
            return try persistResponse(
                response,
                now: now,
                keepPendingTrial: state.pendingTrialAttempt != nil,
                stateIfUnverified: unverified
            )
        } catch let error as TransportError {
            if let token = error.revocationToken,
               (error.kind == .licenseNotEligible || error.kind == .unauthorized),
               let revocation = try? verifier.verifyRevocation(token, expectedNonce: nonce, now: now) {
                let record = RevocationRecord(
                    reason: revocation.reason,
                    observedAt: max(revocation.iat, now),
                    sourceJti: nil
                )
                state.revoked = record
                state.session = nil
                state.latestTrustedTime = max(state.latestTrustedTime, record.observedAt)
                try recordWatermark(state.latestTrustedTime, force: true)
                try writeStoredState(state)
                return LicenseSnapshot.revoked(deviceRef: deviceRef, reason: record.reason)
            }
            throw LeaseClientError.transport(error)
        }
    }

    public func transferCurrentDevice(
        deviceLabel: String,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot {
        let state = try requireStoredState()
        guard state.deviceRef != deviceRef else {
            throw LeaseClientError.migrationNotApplicable
        }
        guard let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        let response: LeaseResponse
        do {
            response = try await transport.transfer(
                refreshCredential: session.refreshCredential,
                previousDeviceRef: state.deviceRef,
                newDeviceRef: deviceRef,
                deviceLabel: deviceLabel
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
        var unverified = state
        unverified.deviceRef = deviceRef
        unverified.session = StoredSession(
            compactLease: response.lease,
            refreshCredential: response.refreshCredential
        )
        return try persistResponse(
            response,
            now: now,
            keepPendingTrial: state.pendingTrialAttempt != nil,
            stateIfUnverified: unverified
        )
    }

    public func syncOnLaunch(
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async -> LicenseSnapshot {
        let current = status(now: now, refreshOutcome: .notAttempted)
        guard current.state == .activeRefreshDue else {
            return current
        }
        do {
            return try await refresh(now: now)
        } catch {
            return status(now: now, refreshOutcome: .retryableFailure)
        }
    }

    public func deactivate() async throws {
        var state = try requireStoredState()
        if let session = state.session {
            do {
                try await transport.deactivate(
                    refreshCredential: session.refreshCredential,
                    deviceRef: state.deviceRef
                )
            } catch let error as TransportError {
                throw LeaseClientError.transport(error)
            }
        }
        state.session = nil
        state.revoked = nil
        try writeStoredState(state)
    }

    public func customerPortalURL() async throws -> PortalSession {
        let state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        do {
            return try await transport.createPortalSession(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func listDevices() async throws -> [ActivatedDevice] {
        let state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        do {
            return try await transport.listDevices(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func deactivateDevice(activationRef: String) async throws -> [ActivatedDevice] {
        var state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        let remaining: [ActivatedDevice]
        do {
            remaining = try await transport.deactivateDevice(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef,
                targetActivationRef: activationRef
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
        if !remaining.contains(where: { $0.isCurrentDevice }) {
            state.session = nil
            state.revoked = nil
            try writeStoredState(state)
        }
        return remaining
    }

    /// Returns auth headers suitable for Sparkle `SUUpdater` / `SPUStandardUpdaterController` delegate (`feedURLRequestForFeed` / `downloadRequest`).
    public func updaterAuthHeaders() throws -> [String: String] {
        let state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        return [
            "Authorization": "Bearer \(session.refreshCredential)",
            "X-AppSeats-Device": deviceRef,
        ]
    }

    public func shareSummary() async throws -> ShareSummary {
        let state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        do {
            return try await transport.shareSummary(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func createShareInvite(campaignId: String? = nil) async throws -> ShareInviteView {
        let state = try requireStoredState()
        guard state.deviceRef == deviceRef, let session = state.session else {
            throw LeaseClientError.notEnrolled
        }
        do {
            return try await transport.createShareInvite(
                refreshCredential: session.refreshCredential,
                deviceRef: deviceRef,
                campaignId: campaignId
            )
        } catch let error as TransportError {
            throw LeaseClientError.transport(error)
        }
    }

    public func importOfflineCertificate(
        _ rawCertificate: String,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> LicenseSnapshot {
        let verified: VerifiedOfflineCertificate
        do {
            verified = try verifier.verifyOfflineCertificate(rawCertificate, now: now)
        } catch let error as LeaseVerificationError {
            throw LeaseClientError.verification(error)
        }
        let existing = try? readStoredState()
        let anchorTime = max(existing?.latestTrustedTime ?? 0, verified.payload.iat)
        let state = StoredState(
            schema: 1,
            deviceRef: deviceRef,
            latestTrustedTime: anchorTime,
            session: nil,
            revoked: nil,
            pendingTrialAttempt: nil,
            offlineCertificate: rawCertificate.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        try recordWatermark(max(anchorTime, now), force: true)
        try writeStoredState(state)
        return snapshotFromOfflineCert(verified)
    }

    private func snapshotFromOfflineCert(_ verified: VerifiedOfflineCertificate) -> LicenseSnapshot {
        let basis: EntitlementBasis = verified.payload.purchaseModel == "subscription" ? .subscription : .perpetual
        if verified.expired {
            return LicenseSnapshot(
                state: .expired,
                basis: basis,
                commercialStatus: .expired,
                plan: verified.payload.plan,
                entitlements: [],
                refreshAfter: nil,
                hardExpiry: verified.payload.exp,
                updatesThrough: verified.payload.updatesThrough,
                seatOverLimit: false,
                evictedDevices: [],
                revocationReason: nil,
                diagnostic: .none,
                deviceRef: deviceRef
            )
        }
        return LicenseSnapshot(
            state: .activeFresh,
            basis: basis,
            commercialStatus: .active,
            plan: verified.payload.plan,
            entitlements: verified.payload.entitlements,
            refreshAfter: nil,
            hardExpiry: (verified.payload.perpetualOffline || verified.payload.sunset) ? nil : verified.payload.exp,
            updatesThrough: verified.payload.updatesThrough,
            seatOverLimit: false,
            evictedDevices: [],
            revocationReason: nil,
            diagnostic: .none,
            deviceRef: deviceRef
        )
    }

    public func status(
        now: Int64 = Int64(Date().timeIntervalSince1970),
        refreshOutcome: RefreshOutcome = .notAttempted
    ) -> LicenseSnapshot {
        let rawData: Data?
        do {
            rawData = try store.read()
        } catch {
            return LicenseSnapshot.stateWithDiagnostic(
                .verificationRequired,
                deviceRef: deviceRef,
                diagnostic: .corruptState
            )
        }

        guard let rawData else {
            return LicenseSnapshot.notEnrolled(deviceRef: deviceRef, diagnostic: .none)
        }

        guard rawData.count <= 64 * 1024,
              let state = try? JSONDecoder().decode(StoredState.self, from: rawData),
              state.schema == 1 else {
            return LicenseSnapshot.stateWithDiagnostic(
                .verificationRequired,
                deviceRef: deviceRef,
                diagnostic: .corruptState
            )
        }

        if state.deviceRef != deviceRef {
            return LicenseSnapshot.stateWithDiagnostic(
                .migrationRequired,
                deviceRef: deviceRef,
                diagnostic: .wrongDevice
            )
        }

        if let revoked = state.revoked {
            return LicenseSnapshot.revoked(deviceRef: deviceRef, reason: revoked.reason)
        }

        guard let session = state.session else {
            if let rawCert = state.offlineCertificate {
                do {
                    let verified = try verifier.verifyOfflineCertificate(rawCert, now: now)
                    return snapshotFromOfflineCert(verified)
                } catch let error as LeaseVerificationError {
                    return mapVerificationDiagnostic(error)
                } catch {
                    return LicenseSnapshot.stateWithDiagnostic(
                        .verificationRequired,
                        deviceRef: deviceRef,
                        diagnostic: .corruptState
                    )
                }
            }
            return LicenseSnapshot.notEnrolled(deviceRef: deviceRef, diagnostic: .none)
        }

        let verified: VerifiedLease
        do {
            verified = try verifier.verify(session.compactLease, now: now)
        } catch let error as LeaseVerificationError {
            return mapVerificationDiagnostic(error)
        } catch {
            return LicenseSnapshot.stateWithDiagnostic(
                .verificationRequired,
                deviceRef: deviceRef,
                diagnostic: .corruptState
            )
        }

        guard verified.coversRelease(releaseEligibleAt: config.releaseEligibleAt) else {
            return LicenseSnapshot.stateWithDiagnostic(
                .verificationRequired,
                deviceRef: deviceRef,
                diagnostic: .releaseIneligible
            )
        }

        let externalTrusted = (try? watermark.latestTrustedTime()) ?? nil
        let latestTrusted = max(state.latestTrustedTime, externalTrusted ?? 0)
        let effectiveTrusted: Int64? = latestTrusted > 0 ? latestTrusted : nil

        var eval = verified.evaluate(
            context: EvaluationContext(
                now: now,
                latestTrustedTime: effectiveTrusted,
                refreshOutcome: refreshOutcome
            )
        )
        if config.perpetualOfflineFallback,
           verified.claims.basis == .perpetual,
           eval == .expired {
            eval = .offlineGrace
        }
        let diagnostic: LicenseDiagnostic = eval == .verificationRequired ? .clockRollback : .none

        if eval != .verificationRequired, eval != .revoked, now > latestTrusted {
            try? recordWatermark(now, force: false)
        }

        return LicenseSnapshot.fromVerified(
            verified,
            state: eval,
            deviceRef: deviceRef,
            diagnostic: diagnostic,
            evictedDevices: []
        )
    }

    public func authorizeEntitlement(
        _ entitlement: String,
        now: Int64 = Int64(Date().timeIntervalSince1970),
        refreshOutcome: RefreshOutcome = .notAttempted
    ) -> Bool {
        status(now: now, refreshOutcome: refreshOutcome).hasEntitlement(entitlement)
    }

    public static func parseActivationDeepLink(_ url: URL) -> String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        let hostIsActivate = components.host?.caseInsensitiveCompare("activate") == .orderedSame
        let pathSegments = components.path
            .split(separator: "/")
            .map(String.init)
            .filter { !$0.isEmpty }
        let firstPathIsActivate = pathSegments.first?.caseInsensitiveCompare("activate") == .orderedSame
        guard hostIsActivate || firstPathIsActivate else {
            return nil
        }
        if let items = components.queryItems {
            for item in items where ["key", "license_key", "licenseKey"].contains(item.name) {
                let value = item.value?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if !value.isEmpty && value.count <= 1024 {
                    return value
                }
            }
        }
        let pathKey: String? = hostIsActivate ? pathSegments.first : pathSegments.dropFirst().first
        if let raw = pathKey?.trimmingCharacters(in: .whitespacesAndNewlines),
           !raw.isEmpty && raw.count <= 1024 {
            return raw
        }
        return nil
    }

    public func enrollFromDeepLink(
        _ url: URL,
        deviceLabel: String,
        now: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> LicenseSnapshot {
        guard let licenseKey = Self.parseActivationDeepLink(url) else {
            throw LeaseClientError.transport(
                TransportError(kind: .invalidInput, message: "activation deep link is missing a license key")
            )
        }
        return try await enroll(licenseKey: licenseKey, deviceLabel: deviceLabel, now: now)
    }

    /// `stateIfUnverified` is saved when the server already rotated the refresh credential but
    /// the new lease fails local checks (a skewed clock, say), so the device keeps a working credential.
    private func persistResponse(
        _ response: LeaseResponse,
        now: Int64,
        keepPendingTrial: Bool,
        stateIfUnverified: StoredState? = nil
    ) throws -> LicenseSnapshot {
        let verified: VerifiedLease
        do {
            verified = try verifier.verify(response.lease, now: now)
        } catch let error as LeaseVerificationError {
            if let stateIfUnverified {
                try writeStoredState(stateIfUnverified)
            }
            throw LeaseClientError.verification(error)
        }

        let prevState = try? readStoredState()
        let prevTrusted = prevState?.latestTrustedTime ?? 0
        let extTrusted = (try? watermark.latestTrustedTime()) ?? 0
        let trustedAnchor = max(prevTrusted, extTrusted, verified.claims.iat)

        let nextState = StoredState(
            schema: 1,
            deviceRef: deviceRef,
            latestTrustedTime: trustedAnchor,
            session: StoredSession(
                compactLease: response.lease,
                refreshCredential: response.refreshCredential
            ),
            revoked: nil,
            pendingTrialAttempt: keepPendingTrial ? prevState?.pendingTrialAttempt : nil
        )
        try recordWatermark(trustedAnchor, force: true)
        try writeStoredState(nextState)

        let eval = verified.evaluate(
            context: EvaluationContext(
                now: now,
                latestTrustedTime: trustedAnchor,
                refreshOutcome: .notAttempted
            )
        )
        return LicenseSnapshot.fromVerified(
            verified,
            state: eval,
            deviceRef: deviceRef,
            diagnostic: eval == .verificationRequired ? .clockRollback : .none,
            evictedDevices: response.evictedDevices
        )
    }

    private func readStoredState() throws -> StoredState? {
        let data: Data?
        do {
            data = try store.read()
        } catch let error as StoreError {
            throw LeaseClientError.store(error)
        }
        guard let data else {
            return nil
        }
        return try JSONDecoder().decode(StoredState.self, from: data)
    }

    private func requireStoredState() throws -> StoredState {
        guard let state = try readStoredState() else {
            throw LeaseClientError.notEnrolled
        }
        return state
    }

    private func writeStoredState(_ state: StoredState) throws {
        do {
            let encoded = try JSONEncoder().encode(state)
            try store.write(encoded)
        } catch let error as StoreError {
            throw LeaseClientError.store(error)
        } catch {
            throw LeaseClientError.store(.ioError(error.localizedDescription))
        }
    }

    private func recordWatermark(_ trustedTime: Int64, force: Bool) throws {
        do {
            try watermark.recordTrustedTime(trustedTime, force: force)
        } catch let error as StoreError {
            throw LeaseClientError.store(error)
        }
    }

    private func generateNonce() throws -> String {
        try generateRandomSecret(byteCount: 16)
    }

    private func generateRandomSecret(byteCount: Int) throws -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw LeaseClientError.store(.keychainStatus(status))
        }
        return base64URLEncode(Data(bytes))
    }

    private func mapVerificationDiagnostic(_ error: LeaseVerificationError) -> LicenseSnapshot {
        let diagnostic: LicenseDiagnostic = switch error {
        case .unknownSigningKey:
            .untrustedKey
        case .wrongDeviceBinding:
            .wrongDevice
        case .notYetValid:
            .clockRollback
        default:
            .corruptState
        }
        return LicenseSnapshot.stateWithDiagnostic(
            .verificationRequired,
            deviceRef: deviceRef,
            diagnostic: diagnostic
        )
    }
}

private struct PublicErrorResponse: Decodable {
    let error: String
    let revocationToken: String?
}
