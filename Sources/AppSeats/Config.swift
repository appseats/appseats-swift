import Foundation

public struct AppSeatsProductPolicy: Codable, Equatable, Sendable {
    public let purchaseModel: String
    public let perpetualUpdatesDays: Int
    public let trialMode: String
    public let trialDurationDays: Int
    public let trialActivationLimit: Int
    public let seatLimitMode: String
    public let paidActivationLimit: Int
    public let entitlements: [String]

    enum CodingKeys: String, CodingKey {
        case purchaseModel = "purchase_model"
        case perpetualUpdatesDays = "perpetual_updates_days"
        case trialMode = "trial_mode"
        case trialDurationDays = "trial_duration_days"
        case trialActivationLimit = "trial_activation_limit"
        case seatLimitMode = "seat_limit_mode"
        case paidActivationLimit = "paid_activation_limit"
        case entitlements
    }
}

public struct AppSeatsClientSettings: Codable, Equatable, Sendable {
    public let productNamespace: String
    public let keychainService: String
    public let allowedPortalHosts: [String]
    public let perpetualOfflineFallback: Bool
    public let deepLinkScheme: String?

    enum CodingKeys: String, CodingKey {
        case productNamespace = "product_namespace"
        case keychainService = "keychain_service"
        case allowedPortalHosts = "allowed_portal_hosts"
        case perpetualOfflineFallback = "perpetual_offline_fallback"
        case deepLinkScheme = "deep_link_scheme"
    }

    public init(
        productNamespace: String,
        keychainService: String,
        allowedPortalHosts: [String],
        perpetualOfflineFallback: Bool,
        deepLinkScheme: String? = nil
    ) {
        self.productNamespace = productNamespace
        self.keychainService = keychainService
        self.allowedPortalHosts = allowedPortalHosts
        self.perpetualOfflineFallback = perpetualOfflineFallback
        self.deepLinkScheme = deepLinkScheme
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        productNamespace = try c.decode(String.self, forKey: .productNamespace)
        keychainService = try c.decode(String.self, forKey: .keychainService)
        allowedPortalHosts = try c.decode([String].self, forKey: .allowedPortalHosts)
        perpetualOfflineFallback = try c.decodeIfPresent(Bool.self, forKey: .perpetualOfflineFallback) ?? false
        deepLinkScheme = try c.decodeIfPresent(String.self, forKey: .deepLinkScheme)
    }
}

public struct AppSeatsTrustedKeyEntry: Codable, Equatable, Sendable {
    public let kid: String
    public let algorithm: SigningAlgorithm?
    public let publicKeyB64url: String

    enum CodingKeys: String, CodingKey {
        case kid
        case algorithm
        case publicKeyB64url = "public_key_b64url"
    }
}

public struct AppSeatsConfig: Codable, Equatable, Sendable {
    public let version: Int
    public let workspace: String
    public let product: String
    public let productId: String
    public let issuer: String
    public let audience: String
    public let endpoint: String
    public let portalUrl: String
    public let keyPrefix: String?
    public let policy: AppSeatsProductPolicy
    public let client: AppSeatsClientSettings
    public let trustedKeys: [AppSeatsTrustedKeyEntry]

    enum CodingKeys: String, CodingKey {
        case version
        case workspace
        case product
        case productId = "product_id"
        case issuer
        case audience
        case endpoint
        case portalUrl = "portal_url"
        case keyPrefix = "key_prefix"
        case policy
        case client
        case trustedKeys = "trusted_keys"
    }

    public static func fromJSONData(_ data: Data) throws -> AppSeatsConfig {
        do {
            return try JSONDecoder().decode(AppSeatsConfig.self, from: data)
        } catch {
            throw LeaseClientError.invalidConfiguration("invalid appseats JSON config: \(error.localizedDescription)")
        }
    }

    public static func fromBundle(
        resource: String = "appseats",
        extension fileExtension: String = "json",
        bundle: Bundle = .main
    ) throws -> AppSeatsConfig {
        guard let url = bundle.url(forResource: resource, withExtension: fileExtension) else {
            throw LeaseClientError.invalidConfiguration("missing \(resource).\(fileExtension) in bundle")
        }
        let data = try Data(contentsOf: url)
        return try fromJSONData(data)
    }

    public func toClientConfig(releaseEligibleAt: Int64? = nil) throws -> LicenseClientConfig {
        let keys: [TrustedKey] = try trustedKeys.map { entry in
            do {
                return try TrustedKey(kid: entry.kid, base64URLPublicKey: entry.publicKeyB64url)
            } catch let err as LeaseVerificationError {
                throw LeaseClientError.verification(err)
            }
        }
        return LicenseClientConfig(
            issuer: issuer,
            audience: audience,
            productNamespace: client.productNamespace,
            trustedKeys: keys,
            knownEntitlements: Set(policy.entitlements),
            releaseEligibleAt: releaseEligibleAt,
            perpetualOfflineFallback: client.perpetualOfflineFallback
        )
    }
}
