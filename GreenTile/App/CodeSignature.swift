import Foundation
import Security

/// What GreenTile can tell about its own code signature, and whether another copy has the same one.
///
/// macOS remembers the Accessibility permission against an app's "designated requirement". For a
/// Developer ID signed app that is "this bundle identifier, signed by this team", which stays the
/// same from version to version, so the permission carries over to an update. For an ad-hoc signed
/// app it is the exact hash of that build, so every new version is a stranger to macOS.
enum CodeSignature {
    /// The team identifier this copy is signed with, or nil for an ad-hoc (or unreadable) signature.
    static var ownTeamID: String? {
        guard let code = ownStaticCode() else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dictionary = info as? [String: Any] else { return nil }
        return dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// True when the app at `url` has a sound signature that meets this copy's own designated
    /// requirement, which means macOS treats it as the same app and keeps its permissions.
    static func matchesOwnRequirement(_ url: URL) -> Bool {
        guard let own = ownStaticCode() else { return false }
        var requirement: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(own, [], &requirement) == errSecSuccess, let requirement else {
            return false
        }
        var other: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &other) == errSecSuccess, let other else { return false }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        return SecStaticCodeCheckValidity(other, flags, requirement) == errSecSuccess
    }

    private static func ownStaticCode() -> SecStaticCode? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess else { return nil }
        return staticCode
    }
}
