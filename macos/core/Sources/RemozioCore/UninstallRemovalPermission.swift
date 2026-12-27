import Darwin

enum UninstallRemovalPermission: Error, Equatable {
    case fullDiskAccessDenied
    case fullDiskAccessIndeterminate
    case fullDiskAccessProbeUnavailable

    /// A signed Setup daemon correlated this read-only open with Open Directory deletion in the macOS 26.6.2 VM.
    /// The caller checks again before each removal effect. Deletion can still report a permission error.
    static func requireFullDiskAccess() throws {
        let descriptor = open("/Library/Preferences/com.apple.TimeMachine.plist",
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else {
            switch errno {
            case EPERM: throw Self.fullDiskAccessDenied
            case ENOENT: throw Self.fullDiskAccessProbeUnavailable
            default: throw Self.fullDiskAccessIndeterminate
            }
        }
        _ = close(descriptor)
    }
}
