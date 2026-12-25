/// The name that a phone gives itself during pairing. It only helps the user recognize the phone, and grants nothing.
public enum PairingPhoneName {
    public static let maximumBytes = 64

    public static func isValid(_ name: String) -> Bool { isDisplayable(name, maximumBytes: maximumBytes) }

    /// Rejects blank text, control characters, line separators and characters that change the text direction.
    static func isDisplayable(_ text: String, maximumBytes: Int) -> Bool {
        (1...maximumBytes).contains(text.utf8.count) && text.unicodeScalars.contains { $0.value != 32 } &&
            text.unicodeScalars.allSatisfy { scalar in
                let n = scalar.value
                return n >= 32 && !(127...159).contains(n) && !(0x2028...0x202e).contains(n) &&
                    !(0x2066...0x2069).contains(n) && n != 0x200e && n != 0x200f
            }
    }

    /// Compares the exact text. Swift's `==` also accepts another Unicode form of the same text.
    static func same(_ first: String?, _ second: String?) -> Bool { first.map { Array($0.utf8) } == second.map { Array($0.utf8) } }
}
