import AppKit
import SwiftUI

/// A permission that only the user can give, in System Settings.
enum MacPermission: CaseIterable {
    case background, fullDiskAccess
}

/// Shows the next clicks in a small panel beside the System Settings window.
///
/// It does not find or press the real controls, because that needs permission to control System Settings.
/// macOS lets every app read the position of a window, so the panel can follow it.
@MainActor
final class PermissionGuide {
    static let shared = PermissionGuide()
    private static let settingsID = "com.apple.systempreferences"

    private var panel: NSPanel?
    private var permission: MacPermission?
    private var follower: Task<Void, Never>?

    /// Call it after System Settings opens. `isAllowed` reads the current state and changes nothing.
    func show(_ permission: MacPermission, isAllowed: @escaping @MainActor () -> Bool) {
        close()
        self.permission = permission
        let content = NSHostingView(rootView: card(permission, allowed: false))
        let panel = NSPanel(contentRect: CGRect(origin: .zero, size: content.fittingSize),
            styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        panel.level = .floating
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentView = content
        self.panel = panel
        follower = Task { [weak self] in await self?.follow(permission, content: content, isAllowed: isAllowed) }
    }

    /// Another guide can be open by now, so each caller closes only its own.
    func close(_ permission: MacPermission) {
        if self.permission == permission { close() }
    }

    private func close() {
        follower?.cancel()
        follower = nil
        permission = nil
        panel?.orderOut(nil)
        panel = nil
    }

    private func card(_ permission: MacPermission, allowed: Bool) -> PermissionGuideCard {
        PermissionGuideCard(permission: permission, allowed: allowed) { [weak self] in self?.close(permission) }
    }

    private func follow(_ permission: MacPermission, content: NSHostingView<PermissionGuideCard>, isAllowed: @MainActor () -> Bool) async {
        let start = ContinuousClock.now
        var nextCheck = start, seen = false, allowedSince: ContinuousClock.Instant?
        while !Task.isCancelled {
            let now = ContinuousClock.now
            if now >= nextCheck {
                nextCheck = now + .seconds(1)
                let allowed = isAllowed()
                if allowed != (allowedSince != nil) {
                    allowedSince = allowed ? now : nil
                    content.rootView = card(permission, allowed: allowed)
                }
            }
            if let allowedSince, now - allowedSince > .seconds(4) { return close() }
            let settings = NSRunningApplication.runningApplications(withBundleIdentifier: Self.settingsID).first
            // System Settings needs some time to open. After that, it is gone because the user closed it.
            if settings != nil { seen = true } else if seen || now - start > .seconds(15) { return close() }
            place(content.fittingSize, beside: settings)
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
        }
    }

    /// The panel shows only while System Settings is in front, so it covers no other app.
    private func place(_ size: CGSize, beside settings: NSRunningApplication?) {
        guard let panel else { return }
        guard let settings, settings.isActive, let window = Self.windowFrame(of: settings),
              let area = NSScreen.screens.max(by: { $0.frame.overlap(window) < $1.frame.overlap(window) })?.visibleFrame else {
            return panel.orderOut(nil)
        }
        let frame = Self.frame(size, beside: window, in: area)
        if panel.frame != frame { panel.setFrame(frame, display: true) }
        if !panel.isVisible { panel.orderFrontRegardless() }
    }

    /// Right of the window, or left of it. With no space on either side it covers the sidebar, not the list.
    nonisolated static func frame(_ size: CGSize, beside window: CGRect, in area: CGRect) -> CGRect {
        var x = window.maxX
        if x + size.width > area.maxX { x = window.minX - size.width }
        if x < area.minX { x = max(area.minX, window.minX) }
        let y = max(min(window.midY - size.height / 2, area.maxY - size.height), area.minY)
        return CGRect(origin: CGPoint(x: x, y: y), size: size)
    }

    private static func windowFrame(of app: NSRunningApplication) -> CGRect? {
        let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[CFString: Any]] ?? []
        let frames = windows.compactMap { info -> CGRect? in
            guard info[kCGWindowOwnerPID] as? pid_t == app.processIdentifier, info[kCGWindowLayer] as? Int == 0,
                  let bounds = info[kCGWindowBounds] as? NSDictionary else { return nil }
            return CGRect(dictionaryRepresentation: bounds)
        }
        // A sheet can be a window of its own. The main window is the largest one.
        guard var frame = frames.max(by: { $0.width * $0.height < $1.width * $1.height }), let primary = NSScreen.screens.first else { return nil }
        // The window list counts from the top of the primary screen. AppKit counts from its bottom.
        frame.origin.y = primary.frame.maxY - frame.maxY
        return frame
    }
}

private extension CGRect {
    func overlap(_ other: CGRect) -> CGFloat {
        let common = intersection(other)
        return common.isNull ? 0 : common.width * common.height
    }
}

struct PermissionGuideCard: View {
    let permission: MacPermission
    let allowed: Bool
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Close", systemImage: "xmark.circle.fill", action: close)
                    .labelStyle(.iconOnly).buttonStyle(.plain).foregroundStyle(.secondary)
            }
            if allowed {
                Label("You can close System Settings.", systemImage: "checkmark.circle.fill").foregroundStyle(Look.accent)
            } else {
                steps
            }
        }
        .padding(20)
        .frame(width: 320)
        .fixedSize(horizontal: false, vertical: true)
        .background(.background, in: shape)
        .overlay { shape.strokeBorder(.separator) }
        .padding(12)
    }

    private var shape: RoundedRectangle { .init(cornerRadius: 18, style: .continuous) }

    private var title: LocalizedStringKey {
        if allowed { return "All set" }
        return switch permission {
        case .background: "Allow Remozio in the background"
        case .fullDiskAccess: "Give Remozio Full Disk Access"
        }
    }

    @ViewBuilder private var steps: some View {
        switch permission {
        case .background:
            GuideStep(number: 1, title: "Scroll down to the background apps", hint: "They are below the apps that open at login.")
            GuideStep(number: 2, title: "Turn on this switch", hint: "macOS can ask for your password.") { SwitchRow() }
        case .fullDiskAccess:
            GuideStep(number: 1, title: "Turn on this switch", hint: "Not in the list? Add Remozio from the Applications folder.") { SwitchRow() }
            GuideStep(number: 2, title: "Confirm Full Disk Access", hint: "macOS warns you first. Access to single folders is not enough.")
            GuideStep(number: 3, title: "Quit and reopen Remozio", hint: "Then choose Uninstall again.")
        }
    }
}

/// One instruction, with a copy of the control to look for.
private struct GuideStep<Sample: View>: View {
    let number: Int
    let title: LocalizedStringKey
    var hint: LocalizedStringKey?
    @ViewBuilder var sample: Sample

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Text(verbatim: "\(number)").font(.caption.bold()).frame(width: 20, height: 20).background(.quaternary, in: .circle)
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.callout.weight(.medium))
                sample
                if let hint { Text(hint).font(.caption).foregroundStyle(.secondary) }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}

private extension GuideStep where Sample == EmptyView {
    init(number: Int, title: LocalizedStringKey, hint: LocalizedStringKey? = nil) {
        self.init(number: number, title: title, hint: hint) { EmptyView() }
    }
}

/// The row of Remozio in System Settings. It takes no clicks.
private struct SwitchRow: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 8) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 24, height: 24)
            Text(verbatim: "Remozio").font(.callout)
            Spacer(minLength: 0)
            if reduceMotion {
                track(on: true)
            } else {
                PhaseAnimator([false, true]) { track(on: $0) } animation: { .smooth(duration: 0.35).delay($0 ? 0.7 : 1.6) }
            }
        }
        .padding(8)
        .background(.quinary, in: .rect(cornerRadius: 10))
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    /// A real switch looks grey here, because this panel is never the active window.
    private func track(on: Bool) -> some View {
        Capsule().fill(on ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.gray.opacity(0.4))).frame(width: 34, height: 18)
            .overlay(alignment: on ? .trailing : .leading) { Capsule().fill(.white).frame(width: 20, height: 14).padding(2) }
    }
}
