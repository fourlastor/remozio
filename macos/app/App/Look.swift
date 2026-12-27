import AppKit
import CoreText
import SwiftUI

/// The parts of the look that both apps share. Everything else is a normal Mac control.
enum Look {
    /// The same dark green as the phone app, and a light one for dark windows.
    static let accent = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? color(0x93CDCB) : color(0x0F4A50)
    })
    /// The text on a button that is filled with the accent.
    static let onAccent = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? color(0x05282B) : .white
    })

    /// Codes use the typeface of the phone app, because the user compares them. `0` and `O`, and `1` and `I`, look different.
    static func code(_ size: CGFloat) -> Font {
        NSFont(name: codeFont, size: size) == nil ? .system(size: size, weight: .bold, design: .monospaced)
            : .custom(codeFont, size: size, relativeTo: .title)
    }

    static func registerFont() {
        guard let file = Bundle.main.url(forResource: codeFont, withExtension: "otf") else { return }
        CTFontManagerRegisterFontsForURL(file as CFURL, .process, nil)
    }

    /// The menu bar shows a hollow mark while Remozio does not run. The menu says it in words.
    @MainActor static func menuBarImage(available: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { bounds in
            NSColor.black.set()
            let mark = NSBezierPath(cgPath: RemozioMark(hollow: !available).path(in: bounds).cgPath)
            mark.windingRule = .evenOdd
            mark.fill()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = available ? "Remozio" : String(localized: "Remozio is not running")
        return image
    }

    private static let codeFont = "IBMPlexMono-Bold"
    private static func color(_ hex: UInt32) -> NSColor {
        NSColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
    }
}

/// A command between two lines, as both apps show it. Fill it with the even-odd rule.
struct RemozioMark: Shape {
    var hollow = false

    func path(in bounds: CGRect) -> Path {
        let unit = min(bounds.width, bounds.height) / 24
        func rectangle(_ x: CGFloat, _ y: CGFloat, _ width: CGFloat, _ height: CGFloat) -> CGRect {
            CGRect(x: bounds.minX + x * unit, y: bounds.minY + y * unit, width: width * unit, height: height * unit)
        }
        var path = Path()
        path.addRect(rectangle(3, 4, 18, 2)); path.addRect(rectangle(3, 18, 18, 2))
        path.addRect(rectangle(3, 9, 11, 6)); path.addRect(rectangle(16, 9, 5, 6))
        if hollow { path.addRect(rectangle(4, 10, 9, 4)); path.addRect(rectangle(17, 10, 3, 4)) }
        return path
    }
}

/// The mark on its tile. It stands where the phone shows the program that asks.
struct RemozioTile: View {
    var body: some View {
        RemozioMark().fill(.white, style: FillStyle(eoFill: true)).padding(5).frame(width: 36, height: 36)
            .background(Color(red: 0x0F / 255, green: 0x4A / 255, blue: 0x50 / 255), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// The one button that continues. macOS draws it grey in a window that is not in front, so its label changes too.
struct MainActionStyle: ViewModifier {
    @Environment(\.isEnabled) private var enabled
    @Environment(\.appearsActive) private var active
    func body(content: Content) -> some View {
        content.buttonStyle(.borderedProminent).tint(Look.accent)
            .foregroundStyle(!enabled ? AnyShapeStyle(.secondary) : active ? AnyShapeStyle(Look.onAccent) : AnyShapeStyle(.primary))
    }
}

/// Work in progress on one line, so the text stays at the same edge as the rest of the sheet.
struct InlineProgressStyle: ProgressViewStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 8) {
            ProgressView().progressViewStyle(.circular).controlSize(.small).accessibilityHidden(true)
            configuration.label
        }
        .accessibilityElement(children: .combine)
    }
}

extension View {
    func mainAction() -> some View { modifier(MainActionStyle()) }
    func sheetTitle() -> some View { font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader) }
}
