/// The name that a phone gives itself during pairing. It only helps the user recognize the phone, and grants nothing.
public enum PairingPhoneName {
    public static let maximumBytes = 64

    public static func isValid(_ name: String) -> Bool { isDisplayable(name, maximumBytes: maximumBytes) }

    /// Characters that show nothing alone. Some emoji and scripts need them between other characters.
    private static let invisible: [ClosedRange<UInt32>] = [
        0x20...0x20, 0xa0...0xa0, 0xad...0xad, 0x34f...0x34f, 0x115f...0x1160, 0x1680...0x1680, 0x17b4...0x17b5,
        0x180b...0x180f, 0x2000...0x200d, 0x202f...0x202f, 0x205f...0x2064, 0x206a...0x206f, 0x2800...0x2800, 0x3000...0x3000,
        0x3164...0x3164, 0xfe00...0xfe0f, 0xfeff...0xfeff, 0xffa0...0xffa0, 0xe0000...0xe0fff]

    /// Rejects text without a visible character, control characters, line separators and characters that change the text direction.
    static func isDisplayable(_ text: String, maximumBytes: Int) -> Bool {
        (1...maximumBytes).contains(text.utf8.count) && text.unicodeScalars.contains { scalar in
            !invisible.contains { $0.contains(scalar.value) }
        } &&
            text.unicodeScalars.allSatisfy { scalar in
                let n = scalar.value
                return n >= 32 && !(127...159).contains(n) && !(0x2028...0x202e).contains(n) &&
                    !(0x2066...0x2069).contains(n) && n != 0x061c && n != 0x200e && n != 0x200f
            }
    }

    /// Compares the exact text. Swift's `==` also accepts another Unicode form of the same text.
    static func same(_ first: String?, _ second: String?) -> Bool { first.map { Array($0.utf8) } == second.map { Array($0.utf8) } }
}
