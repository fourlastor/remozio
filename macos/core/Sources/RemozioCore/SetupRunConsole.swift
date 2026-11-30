import Darwin
import Foundation
import SystemConfiguration

/// Watches the primary console while one Root Setup run is admitted.
final class SetupRunConsole: @unchecked Sendable {
    private final class Observer {
        private let lock = NSLock()
        private let changed: @Sendable () -> Void
        private var invalidated = false
        init(changed: @escaping @Sendable () -> Void) { self.changed = changed }
        var isCurrent: Bool { lock.withLock { !invalidated } }
        func invalidate() {
            lock.withLock { invalidated = true }
            changed()
        }
    }

    private let store: SCDynamicStore
    private let observer: Observer

    init(changed: @escaping @Sendable () -> Void) throws {
        let observer = Observer(changed: changed)
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(observer).toOpaque(),
            retain: { info in
                _ = Unmanaged<Observer>.fromOpaque(info).retain()
                return info
            }, release: { info in Unmanaged<Observer>.fromOpaque(info).release() }, copyDescription: nil)
        guard let key = SCDynamicStoreKeyCreateConsoleUser(nil),
              let store = SCDynamicStoreCreate(nil, "dev.sebastiano.remozio.setup-run" as CFString, { _, _, info in
                  guard let info else { return }
                  Unmanaged<Observer>.fromOpaque(info).takeUnretainedValue().invalidate()
              }, &context),
              SCDynamicStoreSetNotificationKeys(store, [key] as CFArray, nil),
              SCDynamicStoreSetDispatchQueue(store, .global(qos: .utility)) else {
            throw AdministrativeSetupError.unavailable
        }
        self.store = store
        self.observer = observer
    }

    var userID: uid_t? {
        var uid: uid_t = 0
        guard let name = SCDynamicStoreCopyConsoleUser(store, &uid, nil), name as String != "loginwindow",
              uid > 0, uid < UInt32.max, observer.isCurrent else { return nil }
        return uid
    }

    deinit { SCDynamicStoreSetDispatchQueue(store, nil) }
}
