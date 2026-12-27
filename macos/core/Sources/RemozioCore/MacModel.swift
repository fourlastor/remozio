import Darwin
import RemozioProtocol

/// The model identifier of this Mac, such as `Mac16,8`. The phone uses it only to draw the right kind of computer.
enum MacModel {
    static let identifier: String? = read()
    private static func read() -> String? {
        var size = 0
        guard sysctlbyname("hw.model", nil, &size, nil, 0) == 0, (1...64).contains(size) else { return nil }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("hw.model", &bytes, &size, nil, 0) == 0 else { return nil }
        let text = String(decoding: bytes.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
        return RoutingStatusResponse.isMacModel(text) ? text : nil
    }
}
