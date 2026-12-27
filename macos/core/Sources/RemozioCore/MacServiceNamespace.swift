enum MacServiceNamespace {
    static func accepts(_ value: String) -> Bool {
        value == "dev.sebastiano.remozio.macos" || value.hasPrefix("dev.sebastiano.remozio.macos.") ||
            value.hasPrefix("dev.remozio.")
    }
}

extension MacServiceNamespace {
    /// A Mach service name inside the Remozio namespace, made of letters, digits, dots and hyphens.
    static func validServiceName(_ name: String) -> Bool {
        accepts(name) && (1...255).contains(name.utf8.count) &&
            name.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 46 || $0 == 45 }
    }
}
