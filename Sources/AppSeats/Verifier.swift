import CryptoKit
import Foundation

public enum AppSeatsConstants {
    public static let schemaVersion = 1
    public static let defaultLeaseJWSType = "appseats-lease+jwt"
    public static let revocationJWSType = "appseats-revocation+jwt"
    public static let offlineCertJWSType = "appseats-offline-cert+jwt"
    public static let offlineCertFormat = "appseats.lic.v1"
    public static let defaultMaxLeaseLifetimeSeconds: Int64 = 60 * 60 * 24 * 30
    public static let defaultClockToleranceSeconds: Int64 = 300
}

public enum LeaseVerificationError: Error, Equatable, Sendable {
    case invalidConfiguration(String)
    case malformedToken
    case unsupportedAlgorithm
    case unsupportedMediaType
    case unsupportedSchema
    case unknownSigningKey
    case invalidSignature
    case wrongProductBinding
    case wrongDeviceBinding
    case wrongNonceBinding
    case notYetValid
    case invalidClaims
}

public enum SigningAlgorithm: String, Codable, Sendable {
    case edDSA = "EdDSA"
}

public struct TrustedKey: Equatable, Sendable {
    public let kid: String
    public let algorithm: SigningAlgorithm
    public let publicKey: Data

    public init(kid: String, algorithm: SigningAlgorithm = .edDSA, publicKey: Data) {
        self.kid = kid
        self.algorithm = algorithm
        self.publicKey = publicKey
    }

    public init(kid: String, base64URLPublicKey: String) throws {
        guard let decoded = base64URLDecode(base64URLPublicKey), decoded.count == 32 else {
            throw LeaseVerificationError.invalidConfiguration("invalid trusted public key")
        }
        self.kid = kid
        self.algorithm = .edDSA
        self.publicKey = decoded
    }

    public static func parseJSON(_ raw: String) throws -> [TrustedKey] {
        struct WireKey: Decodable {
            let kid: String
            let algorithm: SigningAlgorithm?
            let publicKeyB64url: String

            enum CodingKeys: String, CodingKey {
                case kid
                case algorithm
                case publicKeyB64url = "public_key_b64url"
            }
        }
        guard let data = raw.data(using: .utf8) else {
            throw LeaseVerificationError.invalidConfiguration("non-utf8 trusted keys JSON")
        }
        let wireKeys: [WireKey]
        do {
            wireKeys = try JSONDecoder().decode([WireKey].self, from: data)
        } catch {
            throw LeaseVerificationError.invalidConfiguration("invalid trusted keys JSON")
        }
        return try wireKeys.map { wire in
            guard let keyData = base64URLDecode(wire.publicKeyB64url), keyData.count == 32 else {
                throw LeaseVerificationError.invalidConfiguration("invalid trusted key base64url")
            }
            return TrustedKey(
                kid: wire.kid,
                algorithm: wire.algorithm ?? .edDSA,
                publicKey: keyData
            )
        }
    }
}

public enum EntitlementBasis: String, Codable, Sendable {
    case trial
    case subscription
    case perpetual
    case support
}

public enum CommercialStatus: String, Codable, Sendable {
    case trial
    case active
    case pastDueGrace = "past_due_grace"
    case cancelAtPeriodEnd = "cancel_at_period_end"
    case expired
    case refunded
    case chargeback
    case revoked
    case supportOverride = "support_override"

    public var permitsFullAccess: Bool {
        switch self {
        case .trial, .active, .pastDueGrace, .cancelAtPeriodEnd, .supportOverride:
            return true
        case .expired, .refunded, .chargeback, .revoked:
            return false
        }
    }
}

public enum LeaseAccess: String, Codable, Sendable {
    case full
    case readOnly = "read_only"
}

public enum LicenseState: String, Codable, Sendable {
    case notEnrolled = "not_enrolled"
    case activeFresh = "active_fresh"
    case activeRefreshDue = "active_refresh_due"
    case offlineGrace = "offline_grace"
    case migrationRequired = "migration_required"
    case revoked
    case expired
    case verificationRequired = "verification_required"
}

public enum RefreshOutcome: Sendable {
    case notAttempted
    case retryableFailure
}

public struct EvaluationContext: Sendable {
    public let now: Int64
    public let latestTrustedTime: Int64?
    public let refreshOutcome: RefreshOutcome

    public init(
        now: Int64,
        latestTrustedTime: Int64? = nil,
        refreshOutcome: RefreshOutcome = .notAttempted
    ) {
        self.now = now
        self.latestTrustedTime = latestTrustedTime
        self.refreshOutcome = refreshOutcome
    }
}

public struct LeasePolicy: Equatable, Sendable {
    public let issuer: String
    public let audience: String
    public let deviceRef: String
    public let jwsType: String
    public let maxLeaseLifetimeSeconds: Int64
    public let clockToleranceSeconds: Int64
    public let knownEntitlements: Set<String>

    public init(
        issuer: String,
        audience: String,
        deviceRef: String,
        jwsType: String = AppSeatsConstants.defaultLeaseJWSType,
        maxLeaseLifetimeSeconds: Int64 = AppSeatsConstants.defaultMaxLeaseLifetimeSeconds,
        clockToleranceSeconds: Int64 = AppSeatsConstants.defaultClockToleranceSeconds,
        knownEntitlements: Set<String> = []
    ) throws {
        self.issuer = issuer
        self.audience = audience
        self.deviceRef = deviceRef
        self.jwsType = jwsType
        self.maxLeaseLifetimeSeconds = maxLeaseLifetimeSeconds
        self.clockToleranceSeconds = clockToleranceSeconds
        self.knownEntitlements = knownEntitlements
        try validate()
    }

    public func validate() throws {
        if issuer.isEmpty || issuer.utf8.count > 512 {
            throw LeaseVerificationError.invalidConfiguration("invalid issuer")
        }
        guard isPolicyIdentifier(audience), isPolicyIdentifier(deviceRef) else {
            throw LeaseVerificationError.invalidConfiguration("invalid audience or deviceRef")
        }
        if jwsType.isEmpty || jwsType.utf8.count > 256 || !isJWSTypeString(jwsType) {
            throw LeaseVerificationError.invalidConfiguration("invalid jwsType")
        }
        if maxLeaseLifetimeSeconds <= 0 || clockToleranceSeconds < 0 {
            throw LeaseVerificationError.invalidConfiguration("invalid lifetime or clock tolerance")
        }
        if knownEntitlements.count > 32 {
            throw LeaseVerificationError.invalidConfiguration("too many known entitlements")
        }
        for entitlement in knownEntitlements {
            guard isPolicyIdentifier(entitlement) else {
                throw LeaseVerificationError.invalidConfiguration("invalid entitlement identifier")
            }
        }
    }
}

public struct LeaseClaims: Codable, Equatable, Sendable {
    public let schema: Int
    public let iss: String
    public let aud: String
    public let sub: String
    public let jti: String
    public let iat: Int64
    public let nbf: Int64
    public let refreshAfter: Int64
    public let exp: Int64
    public let device: String
    public let basis: EntitlementBasis
    public let commercialStatus: CommercialStatus
    public let access: LeaseAccess
    public let plan: String
    public let entitlements: [String]
    public let policyVersion: String
    public let trialEndsAt: Int64?
    public let subscriptionEndsAt: Int64?
    public let updatesThrough: Int64?
    public let supportReference: String?
    public let seatOverLimit: Bool

    enum CodingKeys: String, CodingKey {
        case schema, iss, aud, sub, jti, iat, nbf, exp, device, basis, access, plan, entitlements
        case refreshAfter = "refresh_after"
        case commercialStatus = "commercial_status"
        case policyVersion = "policy_version"
        case trialEndsAt = "trial_ends_at"
        case subscriptionEndsAt = "subscription_ends_at"
        case updatesThrough = "updates_through"
        case supportReference = "support_reference"
        case seatOverLimit = "seat_over_limit"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schema = try c.decode(Int.self, forKey: .schema)
        iss = try c.decode(String.self, forKey: .iss)
        aud = try c.decode(String.self, forKey: .aud)
        sub = try c.decode(String.self, forKey: .sub)
        jti = try c.decode(String.self, forKey: .jti)
        iat = try c.decode(Int64.self, forKey: .iat)
        nbf = try c.decode(Int64.self, forKey: .nbf)
        refreshAfter = try c.decode(Int64.self, forKey: .refreshAfter)
        exp = try c.decode(Int64.self, forKey: .exp)
        device = try c.decode(String.self, forKey: .device)
        basis = try c.decode(EntitlementBasis.self, forKey: .basis)
        commercialStatus = try c.decode(CommercialStatus.self, forKey: .commercialStatus)
        access = try c.decode(LeaseAccess.self, forKey: .access)
        plan = try c.decode(String.self, forKey: .plan)
        entitlements = try c.decode([String].self, forKey: .entitlements)
        policyVersion = try c.decode(String.self, forKey: .policyVersion)
        trialEndsAt = try c.decodeIfPresent(Int64.self, forKey: .trialEndsAt)
        subscriptionEndsAt = try c.decodeIfPresent(Int64.self, forKey: .subscriptionEndsAt)
        updatesThrough = try c.decodeIfPresent(Int64.self, forKey: .updatesThrough)
        supportReference = try c.decodeIfPresent(String.self, forKey: .supportReference)
        seatOverLimit = try c.decodeIfPresent(Bool.self, forKey: .seatOverLimit) ?? false
    }
}

public struct RevocationClaims: Codable, Equatable, Sendable {
    public let schema: Int
    public let iss: String
    public let aud: String
    public let device: String
    public let nonce: String
    public let iat: Int64
    public let reason: String
}

public struct OfflineCertificatePayload: Codable, Equatable, Sendable {
    public let iss: String
    public let aud: String
    public let sub: String
    public let lic: String
    public let keyHint: String
    public let plan: String
    public let purchaseModel: String
    public let entitlements: [String]
    public let deviceRef: String?
    public let perpetualOffline: Bool
    public let sunset: Bool
    public let iat: Int64
    public let exp: Int64
    public let updatesThrough: Int64?

    enum CodingKeys: String, CodingKey {
        case iss, aud, sub, lic, plan, entitlements, sunset, iat, exp
        case keyHint = "key_hint"
        case purchaseModel = "purchase_model"
        case deviceRef = "device_ref"
        case perpetualOffline = "perpetual_offline"
        case updatesThrough = "updates_through"
    }
}

public struct VerifiedOfflineCertificate: Equatable, Sendable {
    public let signingKeyID: String
    public let payload: OfflineCertificatePayload
    public let expired: Bool
}

public struct VerifiedLease: Equatable, Sendable {
    public let signingKeyId: String
    public let claims: LeaseClaims
    private let clockToleranceSeconds: Int64

    init(signingKeyId: String, claims: LeaseClaims, clockToleranceSeconds: Int64) {
        self.signingKeyId = signingKeyId
        self.claims = claims
        self.clockToleranceSeconds = clockToleranceSeconds
    }

    public func coversRelease(releaseEligibleAt: Int64?) -> Bool {
        guard let releaseEligibleAt else {
            return true
        }
        guard releaseEligibleAt >= 0 else {
            return false
        }
        switch claims.basis {
        case .perpetual:
            guard let through = claims.updatesThrough else {
                return false
            }
            return releaseEligibleAt <= through
        case .trial, .subscription, .support:
            return true
        }
    }

    public func evaluate(context: EvaluationContext) -> LicenseState {
        if let trusted = context.latestTrustedTime,
           context.now.addingReportingOverflow(clockToleranceSeconds).partialValue < trusted {
            return .verificationRequired
        }
        if context.now >= claims.exp {
            return .expired
        }
        if claims.access == .readOnly || !claims.commercialStatus.permitsFullAccess {
            return .revoked
        }
        if context.now < claims.refreshAfter {
            return .activeFresh
        }
        switch context.refreshOutcome {
        case .notAttempted:
            return .activeRefreshDue
        case .retryableFailure:
            return .offlineGrace
        }
    }

    public func hasEntitlement(_ entitlement: String, context: EvaluationContext) -> Bool {
        let state = evaluate(context: context)
        let isActive = state == .activeFresh || state == .activeRefreshDue || state == .offlineGrace
        return isActive && claims.entitlements.contains(entitlement)
    }
}

private struct LeaseHeader: Decodable {
    let alg: String
    let kid: String
    let typ: String
}

private let maxCompactBytes = 32 * 1024
private let maxHeaderBytes = 1024
private let maxPayloadBytes = 16 * 1024

public struct LeaseVerifier: Sendable {
    public let policy: LeasePolicy
    private let trustedKeys: [String: Curve25519.Signing.PublicKey]

    public init(policy: LeasePolicy, trustedKeys: [TrustedKey]) throws {
        try policy.validate()
        var keyMap: [String: Curve25519.Signing.PublicKey] = [:]
        for key in trustedKeys {
            guard isPolicyIdentifier(key.kid) else {
                throw LeaseVerificationError.invalidConfiguration("invalid kid")
            }
            guard key.algorithm == .edDSA else {
                throw LeaseVerificationError.invalidConfiguration("unsupported key algorithm")
            }
            guard keyMap[key.kid] == nil else {
                throw LeaseVerificationError.invalidConfiguration("duplicate trusted key id")
            }
            do {
                keyMap[key.kid] = try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey)
            } catch {
                throw LeaseVerificationError.invalidConfiguration("invalid Ed25519 public key")
            }
        }
        guard !keyMap.isEmpty else {
            throw LeaseVerificationError.invalidConfiguration("at least one trusted key is required")
        }
        self.policy = policy
        self.trustedKeys = keyMap
    }

    public func verify(_ compactLease: String, now: Int64) throws -> VerifiedLease {
        let (header, payloadData) = try verifySignatureAndDecode(
            compactToken: compactLease,
            expectedType: policy.jwsType
        )
        let claims: LeaseClaims
        do {
            claims = try decodeStrictJSON(LeaseClaims.self, from: payloadData, allowedKeys: Self.leaseClaimKeys)
        } catch let error as LeaseVerificationError {
            throw error
        } catch {
            throw LeaseVerificationError.invalidClaims
        }
        try validateLeaseClaims(claims, now: now)
        return VerifiedLease(
            signingKeyId: header.kid,
            claims: claims,
            clockToleranceSeconds: policy.clockToleranceSeconds
        )
    }

    public func verifyRevocation(
        _ compactToken: String,
        expectedNonce: String,
        now: Int64
    ) throws -> RevocationClaims {
        let (_, payloadData) = try verifySignatureAndDecode(
            compactToken: compactToken,
            expectedType: AppSeatsConstants.revocationJWSType
        )
        let claims: RevocationClaims
        do {
            claims = try decodeStrictJSON(RevocationClaims.self, from: payloadData, allowedKeys: Self.revocationClaimKeys)
        } catch let error as LeaseVerificationError {
            throw error
        } catch {
            throw LeaseVerificationError.invalidClaims
        }
        guard claims.schema == AppSeatsConstants.schemaVersion else {
            throw LeaseVerificationError.unsupportedSchema
        }
        guard claims.iss == policy.issuer, claims.aud == policy.audience else {
            throw LeaseVerificationError.wrongProductBinding
        }
        guard claims.device == policy.deviceRef else {
            throw LeaseVerificationError.wrongDeviceBinding
        }
        guard claims.nonce == expectedNonce else {
            throw LeaseVerificationError.wrongNonceBinding
        }
        guard claims.reason == "license_not_eligible" || claims.reason == "reauthentication_required",
              claims.iat >= 0,
              claims.iat <= now.addingReportingOverflow(policy.clockToleranceSeconds).partialValue else {
            throw LeaseVerificationError.invalidClaims
        }
        return claims
    }

    private func verifySignatureAndDecode(
        compactToken: String,
        expectedType: String
    ) throws -> (LeaseHeader, Data) {
        guard !compactToken.isEmpty, compactToken.utf8.count <= maxCompactBytes else {
            throw LeaseVerificationError.malformedToken
        }
        let parts = compactToken.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            throw LeaseVerificationError.malformedToken
        }
        let headerPart = String(parts[0])
        let payloadPart = String(parts[1])
        let sigPart = String(parts[2])

        guard let headerData = decodeSegment(headerPart, maxBytes: maxHeaderBytes) else {
            throw LeaseVerificationError.malformedToken
        }
        guard let payloadData = decodeSegment(payloadPart, maxBytes: maxPayloadBytes) else {
            throw LeaseVerificationError.malformedToken
        }
        guard let sigData = decodeSegment(sigPart, maxBytes: 128), sigData.count == 64 else {
            throw LeaseVerificationError.malformedToken
        }

        let header: LeaseHeader
        do {
            header = try decodeStrictJSON(LeaseHeader.self, from: headerData, allowedKeys: Self.headerKeys)
        } catch {
            throw LeaseVerificationError.malformedToken
        }

        guard header.alg == "EdDSA" else {
            throw LeaseVerificationError.unsupportedAlgorithm
        }
        guard header.typ == expectedType else {
            throw LeaseVerificationError.unsupportedMediaType
        }
        guard let publicKey = trustedKeys[header.kid] else {
            throw LeaseVerificationError.unknownSigningKey
        }

        let signingInput = Data("\(headerPart).\(payloadPart)".utf8)
        guard publicKey.isValidSignature(sigData, for: signingInput) else {
            throw LeaseVerificationError.invalidSignature
        }
        return (header, payloadData)
    }

    public func verifyOfflineCertificate(
        _ rawCertificate: String,
        now: Int64
    ) throws -> VerifiedOfflineCertificate {
        struct Envelope: Decodable {
            let format: String
            let token: String
        }
        let trimmed = rawCertificate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxCompactBytes else {
            throw LeaseVerificationError.malformedToken
        }
        let compact: String
        if trimmed.hasPrefix("{") {
            guard let data = trimmed.data(using: .utf8),
                  let env = try? JSONDecoder().decode(Envelope.self, from: data) else {
                throw LeaseVerificationError.malformedToken
            }
            guard env.format == AppSeatsConstants.offlineCertFormat else {
                throw LeaseVerificationError.unsupportedSchema
            }
            compact = env.token
        } else {
            compact = trimmed
        }

        let (header, payloadData) = try verifySignatureAndDecode(
            compactToken: compact,
            expectedType: AppSeatsConstants.offlineCertJWSType
        )
        guard !hasDuplicateJSONKeys(payloadData) else {
            throw LeaseVerificationError.invalidClaims
        }
        let payload: OfflineCertificatePayload
        do {
            payload = try JSONDecoder().decode(OfflineCertificatePayload.self, from: payloadData)
        } catch {
            throw LeaseVerificationError.invalidClaims
        }
        guard payload.iss == policy.issuer, payload.aud == policy.audience else {
            throw LeaseVerificationError.wrongProductBinding
        }
        if let boundDevice = payload.deviceRef, boundDevice != policy.deviceRef {
            throw LeaseVerificationError.wrongDeviceBinding
        }
        guard payload.iat >= 0, payload.exp > payload.iat else {
            throw LeaseVerificationError.invalidClaims
        }
        if now.addingReportingOverflow(policy.clockToleranceSeconds).partialValue < payload.iat {
            throw LeaseVerificationError.notYetValid
        }
        let expired = !payload.perpetualOffline
            && !payload.sunset
            && now > payload.exp.addingReportingOverflow(policy.clockToleranceSeconds).partialValue
        return VerifiedOfflineCertificate(
            signingKeyID: header.kid,
            payload: payload,
            expired: expired
        )
    }

    private func validateLeaseClaims(_ claims: LeaseClaims, now: Int64) throws {
        guard claims.schema == AppSeatsConstants.schemaVersion else {
            throw LeaseVerificationError.unsupportedSchema
        }
        guard claims.iss == policy.issuer, claims.aud == policy.audience else {
            throw LeaseVerificationError.wrongProductBinding
        }
        guard claims.device == policy.deviceRef else {
            throw LeaseVerificationError.wrongDeviceBinding
        }
        for id in [claims.sub, claims.jti, claims.aud, claims.device, claims.plan, claims.policyVersion] {
            guard isPolicyIdentifier(id) else {
                throw LeaseVerificationError.invalidClaims
            }
        }
        guard claims.entitlements.count <= 32 else {
            throw LeaseVerificationError.invalidClaims
        }
        var previous: String?
        for entitlement in claims.entitlements {
            guard isPolicyIdentifier(entitlement) else {
                throw LeaseVerificationError.invalidClaims
            }
            if !policy.knownEntitlements.isEmpty && !policy.knownEntitlements.contains(entitlement) {
                throw LeaseVerificationError.invalidClaims
            }
            if let prev = previous, prev >= entitlement {
                throw LeaseVerificationError.invalidClaims
            }
            previous = entitlement
        }
        guard claims.iat >= 0,
              claims.iat <= claims.nbf,
              claims.nbf <= claims.refreshAfter,
              claims.refreshAfter <= claims.exp else {
            throw LeaseVerificationError.invalidClaims
        }
        let lifetime = claims.exp - claims.iat
        guard lifetime > 0, lifetime <= policy.maxLeaseLifetimeSeconds else {
            throw LeaseVerificationError.invalidClaims
        }
        if now.addingReportingOverflow(policy.clockToleranceSeconds).partialValue < claims.nbf {
            throw LeaseVerificationError.notYetValid
        }
        if claims.access == .readOnly && !claims.entitlements.isEmpty {
            throw LeaseVerificationError.invalidClaims
        }
        if claims.access == .full && !claims.commercialStatus.permitsFullAccess {
            throw LeaseVerificationError.invalidClaims
        }
        switch claims.basis {
        case .trial:
            guard claims.commercialStatus == .trial,
                  let trialEndsAt = claims.trialEndsAt,
                  trialEndsAt > claims.iat,
                  trialEndsAt >= claims.exp,
                  claims.subscriptionEndsAt == nil,
                  claims.updatesThrough == nil,
                  claims.supportReference == nil else {
                throw LeaseVerificationError.invalidClaims
            }
        case .subscription:
            guard claims.commercialStatus != .trial,
                  claims.commercialStatus != .supportOverride,
                  claims.trialEndsAt == nil,
                  let subEndsAt = claims.subscriptionEndsAt,
                  subEndsAt >= claims.exp,
                  claims.updatesThrough == nil,
                  claims.supportReference == nil else {
                throw LeaseVerificationError.invalidClaims
            }
        case .perpetual:
            guard claims.commercialStatus == .active,
                  claims.trialEndsAt == nil,
                  claims.subscriptionEndsAt == nil,
                  claims.updatesThrough != nil,
                  claims.supportReference == nil else {
                throw LeaseVerificationError.invalidClaims
            }
        case .support:
            guard claims.commercialStatus == .supportOverride,
                  claims.trialEndsAt == nil,
                  claims.subscriptionEndsAt == nil,
                  claims.updatesThrough == nil,
                  let ref = claims.supportReference,
                  !ref.isEmpty else {
                throw LeaseVerificationError.invalidClaims
            }
        }
        if let supportRef = claims.supportReference, !isPolicyIdentifier(supportRef) {
            throw LeaseVerificationError.invalidClaims
        }
        for ts in [claims.trialEndsAt, claims.subscriptionEndsAt, claims.updatesThrough].compactMap({ $0 }) {
            guard ts >= 0 else {
                throw LeaseVerificationError.invalidClaims
            }
        }
    }

    private static let headerKeys: Set<String> = ["alg", "kid", "typ"]
    private static let leaseClaimKeys: Set<String> = [
        "schema", "iss", "aud", "sub", "jti", "iat", "nbf", "refresh_after", "exp",
        "device", "basis", "commercial_status", "access", "plan", "entitlements",
        "policy_version", "trial_ends_at", "subscription_ends_at", "updates_through",
        "support_reference", "seat_over_limit",
    ]
    private static let revocationClaimKeys: Set<String> = [
        "schema", "iss", "aud", "device", "nonce", "iat", "reason",
    ]
}

private func decodeStrictJSON<T: Decodable>(
    _ type: T.Type,
    from data: Data,
    allowedKeys: Set<String>
) throws -> T {
    if hasDuplicateJSONKeys(data) {
        throw LeaseVerificationError.malformedToken
    }
    let object = try JSONSerialization.jsonObject(with: data, options: [])
    guard let dict = object as? [String: Any] else {
        throw LeaseVerificationError.malformedToken
    }
    for key in dict.keys where !allowedKeys.contains(key) {
        throw LeaseVerificationError.invalidClaims
    }
    return try JSONDecoder().decode(T.self, from: data)
}

private func decodeSegment(_ encoded: String, maxBytes: Int) -> Data? {
    guard encoded.count <= maxBytes * 2,
          let decoded = base64URLDecode(encoded),
          !decoded.isEmpty,
          decoded.count <= maxBytes else {
        return nil
    }
    return decoded
}

private func isPolicyIdentifier(_ value: String) -> Bool {
    guard !value.isEmpty, value.utf8.count <= 256 else {
        return false
    }
    return value.utf8.allSatisfy { byte in
        (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
            || byte == 0x2E
            || byte == 0x5F
            || byte == 0x3A
            || byte == 0x2F
            || byte == 0x2D
    }
}

private func isJWSTypeString(_ value: String) -> Bool {
    value.utf8.allSatisfy { byte in
        (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
            || byte == 0x2E
            || byte == 0x5F
            || byte == 0x3A
            || byte == 0x2B
            || byte == 0x2D
    }
}

/// Scans RFC 8259 JSON objects for duplicate keys at any nesting level.
private func hasDuplicateJSONKeys(_ data: Data) -> Bool {
    let bytes = [UInt8](data)
    var index = 0

    func skipWS() {
        while index < bytes.count {
            let b = bytes[index]
            if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                index += 1
            } else {
                break
            }
        }
    }

    func readString() -> String? {
        guard index < bytes.count, bytes[index] == 0x22 else { return nil }
        index += 1
        var collected: [UInt8] = []
        while index < bytes.count {
            let b = bytes[index]
            index += 1
            if b == 0x22 {
                return String(bytes: collected, encoding: .utf8)
            }
            if b == 0x5C {
                guard index < bytes.count else { return nil }
                let esc = bytes[index]
                index += 1
                switch esc {
                case 0x22, 0x5C, 0x2F: collected.append(esc)
                case 0x62: collected.append(0x08)
                case 0x66: collected.append(0x0C)
                case 0x6E: collected.append(0x0A)
                case 0x72: collected.append(0x0D)
                case 0x74: collected.append(0x09)
                case 0x75:
                    guard index + 4 <= bytes.count else { return nil }
                    let hex = String(bytes: bytes[index..<(index + 4)], encoding: .ascii)
                    guard let hex, let cp = UInt16(hex, radix: 16) else { return nil }
                    index += 4
                    if (0xD800...0xDBFF).contains(cp), index + 6 <= bytes.count, bytes[index] == 0x5C, bytes[index + 1] == 0x75 {
                        let lowHex = String(bytes: bytes[(index + 2)..<(index + 6)], encoding: .ascii)
                        if let lowHex, let low = UInt16(lowHex, radix: 16), (0xDC00...0xDFFF).contains(low) {
                            index += 6
                            let scalar = 0x10000 + ((UInt32(cp - 0xD800) << 10) | UInt32(low - 0xDC00))
                            if let u = UnicodeScalar(scalar) {
                                collected.append(contentsOf: String(u).utf8)
                            }
                            continue
                        }
                    }
                    if let u = UnicodeScalar(cp) {
                        collected.append(contentsOf: String(u).utf8)
                    }
                default:
                    return nil
                }
            } else {
                collected.append(b)
            }
        }
        return nil
    }

    func scanValue() -> Bool {
        skipWS()
        guard index < bytes.count else { return true }
        switch bytes[index] {
        case 0x7B: // {
            index += 1
            skipWS()
            if index < bytes.count, bytes[index] == 0x7D {
                index += 1
                return false
            }
            var seen = Set<String>()
            while index < bytes.count {
                skipWS()
                guard let key = readString() else { return true }
                if !seen.insert(key).inserted {
                    return true
                }
                skipWS()
                guard index < bytes.count, bytes[index] == 0x3A else { return true }
                index += 1
                if scanValue() {
                    return true
                }
                skipWS()
                guard index < bytes.count else { return true }
                if bytes[index] == 0x2C {
                    index += 1
                    continue
                }
                if bytes[index] == 0x7D {
                    index += 1
                    return false
                }
                return true
            }
            return true
        case 0x5B: // [
            index += 1
            skipWS()
            if index < bytes.count, bytes[index] == 0x5D {
                index += 1
                return false
            }
            while index < bytes.count {
                if scanValue() {
                    return true
                }
                skipWS()
                guard index < bytes.count else { return true }
                if bytes[index] == 0x2C {
                    index += 1
                    continue
                }
                if bytes[index] == 0x5D {
                    index += 1
                    return false
                }
                return true
            }
            return true
        case 0x22: // "
            return readString() == nil
        default:
            while index < bytes.count {
                let b = bytes[index]
                if b == 0x2C || b == 0x7D || b == 0x5D || b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
                    break
                }
                index += 1
            }
            return false
        }
    }

    return scanValue()
}
