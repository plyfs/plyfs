import Foundation
import PlyFSKitExtension
import XCTest

final class PlyFSKitBridgeTests: XCTestCase {
    private func demoImagePath() throws -> String {
        if let envPath = ProcessInfo.processInfo.environment["PLYFS_DEMO_IMAGE"],
           FileManager.default.fileExists(atPath: envPath) {
            return envPath
        }
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let candidate = repoRoot.appendingPathComponent("assets/demo-qcow2-iso.qcow2").path
        guard FileManager.default.fileExists(atPath: candidate) else {
            throw XCTSkip("Demo compound image not found at \(candidate)")
        }
        return candidate
    }

    func testProbeOpenEnumerateReadAndReclaim() throws {
        let imagePath = try demoImagePath()

        let probed = try PlyFSVolumeBridge.probe(path: imagePath)
        XCTAssertFalse(probed.isEmpty)

        let vol = try PlyFSVolumeBridge(path: imagePath)
        defer { vol.close() }
        XCTAssertFalse(vol.detectedFormat.isEmpty)
        XCTAssertEqual(vol.activeInodeCount, 1)

        let rootAttr = try vol.getattr(itemID: PlyFSVolumeBridge.rootID)
        XCTAssertEqual(rootAttr.itemID, PlyFSVolumeBridge.rootID)
        XCTAssertTrue(rootAttr.isDirectory)

        let (entries, eof) = try vol.readdir(dirID: PlyFSVolumeBridge.rootID)
        XCTAssertTrue(eof)
        XCTAssertFalse(entries.isEmpty)

        // Cookie pagination (1 entry per page)
        var paged: [PlyFSDirEntry] = []
        var cookie: UInt64 = 0
        var done = false
        while !done {
            let page = try vol.readdir(dirID: PlyFSVolumeBridge.rootID, startCookie: cookie, limit: 1)
            paged.append(contentsOf: page.entries)
            if let last = page.entries.last {
                cookie = last.nextCookie
            } else {
                break
            }
            done = page.eof
        }
        XCTAssertEqual(paged.map(\.name), entries.map(\.name))

        // Lookup + read first regular file + reclaim eviction
        for entry in entries {
            let lookedUp = try vol.lookup(parentID: PlyFSVolumeBridge.rootID, name: entry.name)
            XCTAssertEqual(lookedUp.itemID, entry.itemID)
            if !lookedUp.isDirectory && lookedUp.size > 0 {
                let data = try vol.read(itemID: lookedUp.itemID, offset: 0, length: Int(lookedUp.size))
                XCTAssertEqual(data.count, Int(lookedUp.size))
            }
            try vol.reclaim(itemID: lookedUp.itemID)
        }
        XCTAssertEqual(vol.activeInodeCount, 1)
    }
}
