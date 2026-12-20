import CryptoKit
import Foundation
import IOKit

public enum DeviceIdentityError: Error, Equatable, Sendable {
    case invalidDomain
    case invalidProductNamespace
    case invalidHardwareIdentifier
    case unavailableHardwareIdentifier
}

public enum DeviceIdentity {
    public static let defaultDomain = "appseats-device-ref:v1"

    /// Derives a scoped, opaque `device:v1:<base64url>` identifier matching the Rust `appseats` crate byte-for-byte.
    public static func deriveDeviceRef(
        domain: String = defaultDomain,
        productNamespace: String,
        platformUUID: String
    ) throws -> String {
        let trimmedDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedNamespace = productNamespace.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUUID = platformUUID.trimmingCharacters(in: .whitespacesAndNewlines)

        guard isValidIdentifier(trimmedDomain) else {
            throw DeviceIdentityError.invalidDomain
        }
        guard isValidIdentifier(trimmedNamespace) else {
            throw DeviceIdentityError.invalidProductNamespace
        }
        guard !trimmedUUID.isEmpty, trimmedUUID.utf8.count <= 256,
              !trimmedUUID.contains("\0") else {
            throw DeviceIdentityError.invalidHardwareIdentifier
        }

        var input = Data()
        input.append(contentsOf: trimmedDomain.utf8)
        input.append(0)
        input.append(contentsOf: trimmedNamespace.utf8)
        input.append(0)
        input.append(contentsOf: trimmedUUID.utf8)

        let digest = SHA256.hash(data: input)
        return "device:v1:\(base64URLEncode(Data(digest)))"
    }

    /// Reads the host Mac's `IOPlatformUUID` directly from `IOPlatformExpertDevice` and hashes it into a scoped `device_ref`.
    public static func currentDeviceRef(
        domain: String = defaultDomain,
        productNamespace: String
    ) throws -> String {
        let uuid = try currentPlatformUUID()
        return try deriveDeviceRef(
            domain: domain,
            productNamespace: productNamespace,
            platformUUID: uuid
        )
    }

    public static func currentPlatformUUID() throws -> String {
        guard let matching = IOServiceMatching("IOPlatformExpertDevice") else {
            throw DeviceIdentityError.unavailableHardwareIdentifier
        }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matching)
        guard service != 0 else {
            throw DeviceIdentityError.unavailableHardwareIdentifier
        }
        defer { IOObjectRelease(service) }

        guard let rawProperty = IORegistryEntryCreateCFProperty(
            service,
            kIOPlatformUUIDKey as CFString,
            kCFAllocatorDefault,
            0
        )?.takeRetainedValue() else {
            throw DeviceIdentityError.unavailableHardwareIdentifier
        }

        guard let uuid = rawProperty as? String else {
            throw DeviceIdentityError.unavailableHardwareIdentifier
        }
        let trimmed = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw DeviceIdentityError.unavailableHardwareIdentifier
        }
        return trimmed
    }
}

private func isValidIdentifier(_ value: String) -> Bool {
    guard !value.isEmpty, value.utf8.count <= 256 else {
        return false
    }
    return value.utf8.allSatisfy { byte in
        (byte >= 0x30 && byte <= 0x39) // 0-9
            || (byte >= 0x41 && byte <= 0x5A) // A-Z
            || (byte >= 0x61 && byte <= 0x7A) // a-z
            || byte == 0x2E // .
            || byte == 0x5F // _
            || byte == 0x3A // :
            || byte == 0x2F // /
            || byte == 0x2D // -
    }
}

func base64URLEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func base64URLDecode(_ string: String) -> Data? {
    guard !string.isEmpty,
          !string.contains("+"),
          !string.contains("/"),
          !string.contains("=") else {
        return nil
    }
    var padded = string
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let remainder = padded.count % 4
    if remainder != 0 {
        if remainder == 1 {
            return nil
        }
        padded.append(String(repeating: "=", count: 4 - remainder))
    }
    return Data(base64Encoded: padded)
}
