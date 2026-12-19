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
        XCTAssertFalse(vol.isWritable)
        XCTAssertEqual(vol.activeInodeCount, 1)

        XCTAssertThrowsError(try vol.create(parentID: PlyFSVolumeBridge.rootID, name: "ro.txt")) { err in
            XCTAssertEqual(err as? PlyFSBridgeError, .accessDenied)
        }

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

    func testCowWriteCopyUpUnlinkAndRename() throws {
        let imagePath = try demoImagePath()
        let upperURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("plyfs-swift-cow-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: upperURL) }

        let vol = try PlyFSVolumeBridge(path: imagePath, upperDir: upperURL.path)
        defer { vol.close() }
        XCTAssertTrue(vol.isWritable)

        // Create, write, truncate, read back
        let file = try vol.create(parentID: PlyFSVolumeBridge.rootID, name: "swift_cow.txt")
        let payload = Data("hello-fskit-cow-world".utf8)
        let nw = try vol.write(itemID: file.itemID, offset: 0, data: payload)
        XCTAssertEqual(nw, payload.count)
        try vol.truncate(itemID: file.itemID, newSize: 15)

        let readBack = try vol.read(itemID: file.itemID, offset: 0, length: 32)
        XCTAssertEqual(String(data: readBack, encoding: .utf8), "hello-fskit-cow")

        // Mkdir + rename into subdir
        let sub = try vol.mkdir(parentID: PlyFSVolumeBridge.rootID, name: "sub")
        try vol.rename(
            srcParentID: PlyFSVolumeBridge.rootID,
            srcName: "swift_cow.txt",
            dstParentID: sub.itemID,
            dstName: "moved.txt"
        )
        let moved = try vol.lookup(parentID: sub.itemID, name: "moved.txt")
        XCTAssertEqual(moved.itemID, file.itemID)

        // Whiteout unlink of first lower regular file
        let (entries, _) = try vol.readdir(dirID: PlyFSVolumeBridge.rootID)
        if let lowerFile = entries.first(where: { !$0.isDirectory }) {
            try vol.unlink(parentID: PlyFSVolumeBridge.rootID, name: lowerFile.name)
            XCTAssertThrowsError(try vol.lookup(parentID: PlyFSVolumeBridge.rootID, name: lowerFile.name)) { err in
                XCTAssertEqual(err as? PlyFSBridgeError, .notFound)
            }
        }
    }
}
