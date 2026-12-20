import Foundation
import Security
import os

public enum StoreError: Error, Equatable, Sendable {
    case keychainStatus(OSStatus)
    case invalidAccessGroup
    case ioError(String)
}

public protocol SecretStore: Sendable {
    func read() throws -> Data?
    func write(_ value: Data) throws
    func clear() throws
}

public final class InMemorySecretStore: SecretStore, Sendable {
    private let state = OSAllocatedUnfairLock<Data?>(initialState: nil)

    public init() {}

    public func read() throws -> Data? {
        state.withLock { $0 }
    }

    public func write(_ value: Data) throws {
        state.withLock { $0 = value }
    }

    public func clear() throws {
        state.withLock { $0 = nil }
    }
}

public final class KeychainSecretStore: SecretStore, Sendable {
    public let service: String
    public let account: String
    public let accessGroup: String?

    public init(service: String, account: String = "license_state", accessGroup: String? = nil) throws {
        if let accessGroup {
            let trimmed = accessGroup.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.utf8.count > 256 || trimmed.contains("\0") {
                throw StoreError.invalidAccessGroup
            }
        }
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    public func read() throws -> Data? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw StoreError.keychainStatus(status)
        }
        return result as? Data
    }

    public func write(_ value: Data) throws {
        let query = baseQuery()
        let updateAttributes: [String: Any] = [
            kSecValueData as String: value,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw StoreError.keychainStatus(updateStatus)
        }

        var addQuery = query
        addQuery[kSecValueData as String] = value
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw StoreError.keychainStatus(addStatus)
        }
    }

    public func clear() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw StoreError.keychainStatus(status)
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }
}

public protocol WatermarkStore: Sendable {
    func latestTrustedTime() throws -> Int64?
    func recordTrustedTime(_ trustedTime: Int64, force: Bool) throws
}

public struct NoopWatermarkStore: WatermarkStore {
    public init() {}

    public func latestTrustedTime() throws -> Int64? {
        nil
    }

    public func recordTrustedTime(_ trustedTime: Int64, force: Bool) throws {}
}

public final class FileWatermarkStore: WatermarkStore, Sendable {
    private static let minFlushIntervalSeconds: Int64 = 300

    private struct Payload: Codable {
        var schema: UInt16
        var latestTrustedTime: Int64
    }

    private struct State {
        var loaded: Bool = false
        var cachedTime: Int64?
        var lastPersistedTime: Int64?
    }

    public let fileURL: URL
    private let lock = OSAllocatedUnfairLock<State>(initialState: State())

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func latestTrustedTime() throws -> Int64? {
        try lock.withLock { state in
            try ensureLoaded(&state)
            return state.cachedTime
        }
    }

    public func recordTrustedTime(_ trustedTime: Int64, force: Bool) throws {
        guard trustedTime >= 0 else {
            return
        }
        try lock.withLock { state in
            try ensureLoaded(&state)
            let next = max(state.cachedTime ?? 0, trustedTime)
            if state.cachedTime == next && !force {
                return
            }
            state.cachedTime = next
            let shouldFlush = force
                || state.lastPersistedTime == nil
                || next - (state.lastPersistedTime ?? 0) >= Self.minFlushIntervalSeconds
            if shouldFlush {
                try persist(next)
                state.lastPersistedTime = next
            }
        }
    }

    private func ensureLoaded(_ state: inout State) throws {
        guard !state.loaded else {
            return
        }
        state.loaded = true
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return
        }
        let data = try Data(contentsOf: fileURL)
        guard !data.isEmpty, data.count <= 4096 else {
            return
        }
        if let decoded = try? JSONDecoder().decode(Payload.self, from: data), decoded.schema == 1 {
            state.cachedTime = decoded.latestTrustedTime
            state.lastPersistedTime = decoded.latestTrustedTime
        }
    }

    private func persist(_ trustedTime: Int64) throws {
        let parent = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(Payload(schema: 1, latestTrustedTime: trustedTime))
        try data.write(to: fileURL, options: .atomic)
    }
}
