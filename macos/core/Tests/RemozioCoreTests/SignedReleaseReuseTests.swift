import Foundation
import XCTest
@testable import RemozioCore

final class SignedReleaseReuseTests: XCTestCase {
    private let bundle = PreparationFileIdentity(device: 1, inode: 42)

    private func evidence() throws -> SignedReleaseEvidence {
        let app = try ReleaseComponent(role: .app, identifier: "dev.remozio.app", generation: 1,
            relativePath: "Contents/MacOS/App", codeDirectoryHash: nil, build: "1", teamID: "ABCDEFGHIJ", formats: [])
        return try SignedReleaseEvidence(manifest: .init(release: "0.1.0", build: "1", components: [app], dependencies: []),
            codeDirectoryHashes: [.app: Data(repeating: 7, count: 20)])
    }

    private func tree(files: Int = 3) -> ReleaseCopyCounts {
        var counts = ReleaseCopyCounts()
        counts.entries = files + 1; counts.files = files; counts.bytes = UInt64(files) * 100
        return counts
    }

    func testEvidenceIsReusedOnlyInsideTheScopeForTheSameBundleAndTree() throws {
        let reuse = PackageBootstrap.SignedReleaseReuse()
        let release = try evidence()
        reuse.store(release, bundle: bundle, tree: tree())
        XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()), "outside a scope nothing is held")
        try reuse.scoped {
            XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()))
            reuse.store(release, bundle: bundle, tree: tree())
            XCTAssertEqual(reuse.evidence(bundle: bundle, tree: tree())?.manifest, release.manifest)
            XCTAssertNil(reuse.evidence(bundle: .init(device: 1, inode: 43), tree: tree()))
            XCTAssertNil(reuse.evidence(bundle: .init(device: 2, inode: 42), tree: tree()))
            XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree(files: 4)))
        }
        XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()), "closing the scope drops the evidence")
    }

    func testAThrowingScopeStillDropsTheEvidence() throws {
        struct Stop: Error {}
        let reuse = PackageBootstrap.SignedReleaseReuse()
        let release = try evidence()
        XCTAssertThrowsError(try reuse.scoped {
            reuse.store(release, bundle: bundle, tree: tree())
            throw Stop()
        })
        try reuse.scoped { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree())) }
    }
}
