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

    private func tree(files: Int = 3) -> PackageBootstrap.SignedReleaseReuse.Tree {
        var counts = ReleaseCopyCounts()
        counts.entries = files + 1; counts.files = files; counts.bytes = UInt64(files) * 100
        return .counts(counts)
    }

    func testEvidenceIsReusedOnlyInsideAScopeForTheSameBundleAndTree() throws {
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let release = try evidence()
        reuse.store(release, bundle: bundle, tree: tree())
        XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()), "outside a scope nothing is stored")
        try reuse.scoped(fresh: true, caller: .begin) {
            XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()))
            reuse.store(release, bundle: bundle, tree: tree())
            XCTAssertEqual(reuse.evidence(bundle: bundle, tree: tree())?.manifest, release.manifest)
            XCTAssertNil(reuse.evidence(bundle: .init(device: 1, inode: 43), tree: tree()))
            XCTAssertNil(reuse.evidence(bundle: .init(device: 2, inode: 42), tree: tree()))
            XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree(files: 4)))
        }
        XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()), "a closed scope gives nothing")
    }

    func testStatusScopesKeepTheEvidenceAndAFreshScopeDropsIt() throws {
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree())) }
        reuse.scoped(fresh: true, caller: .begin) { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree())) }
    }

    func testEvidenceExpiresAfterTheMaximumAge() throws {
        var clock: UInt64 = 1_000
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { clock })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        clock += PackageBootstrap.SignedReleaseReuse.maximumAge
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree())) }
        clock += 1
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree())) }
        clock = 1_000
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree()), "expired evidence is dropped") }
    }

    func testAClockThatGoesBackDropsTheEvidence() throws {
        var clock: UInt64 = 1_000
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { clock })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        clock = 999
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree())) }
    }

    func testAThrowingFreshScopeStillDropsEarlierEvidence() throws {
        struct Stop: Error {}
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        XCTAssertThrowsError(try reuse.scoped(fresh: true, caller: .begin) { throw Stop() })
        reuse.scoped(fresh: false, caller: .status) { XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree())) }
    }

    func testAnOuterScopeKeepsReusingAfterAnOverlappingInnerScopeExits() throws {
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        reuse.scoped(fresh: false, caller: .status) {
            reuse.scoped(fresh: false, caller: .status) { XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree())) }
            XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree()), "the outer scope is still open")
            reuse.store(release, bundle: bundle, tree: tree(files: 5))
            XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree(files: 5)), "the outer scope still stores")
        }
        XCTAssertNil(reuse.evidence(bundle: bundle, tree: tree(files: 5)), "no scope is open")
    }

    func testScopesOverlappingOnOtherThreadsDoNotCloseTheDrainScope() throws {
        let reuse = PackageBootstrap.SignedReleaseReuse(now: { 0 })
        let release = try evidence()
        reuse.scoped(fresh: true, caller: .begin) { reuse.store(release, bundle: bundle, tree: tree()) }
        reuse.scoped(fresh: false, caller: .status) {
            DispatchQueue.concurrentPerform(iterations: 64) { _ in
                reuse.scoped(fresh: false, caller: .status) { _ = reuse.evidence(bundle: bundle, tree: tree()) }
            }
            XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: tree()))
        }
    }
}
