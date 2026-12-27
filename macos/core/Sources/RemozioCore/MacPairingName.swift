import Foundation
import RemozioProtocol
import SystemConfiguration

/// The name that the phone shows for this Mac. It only helps the user recognize the Mac, and grants nothing.
public enum MacPairingName {
    /// The computer name from System Settings.
    public static func current() -> String { from(SCDynamicStoreCopyComputerName(nil, nil) as String?) }

    /// Shortens a long name between characters. A name that the phone could not show safely becomes "Mac".
    static func from(_ name: String?) -> String {
        var result = (name ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        while result.utf8.count > PairingPhoneName.maximumBytes { result.removeLast() }
        return PairingPhoneName.isValid(result) ? result : "Mac"
    }
}
