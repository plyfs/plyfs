import CPlyFSKitBridge
import Foundation

public enum PlyFSBridgeError: Error, Equatable {
    case invalidArgument
    case notFound
    case accessDenied
    case ioError(code: Int32)

    init(cError: plyfs_error_t) {
        switch cError {
        case UInt32(PLYFS_ERR_INVALID_ARGUMENT):
            self = .invalidArgument
        case UInt32(PLYFS_ERR_NOT_FOUND):
            self = .notFound
        case UInt32(PLYFS_ERR_ACCESS_DENIED):
            self = .accessDenied
        default:
            self = .ioError(code: Int32(bitPattern: cError))
        }
    }
}

public struct PlyFSItemAttributes: Equatable {
    public let itemID: UInt64
    public let parentID: UInt64
    public let size: UInt64
    public let blocks: UInt64
    public let atimeNs: Int64
    public let mtimeNs: Int64
    public let ctimeNs: Int64
    public let mode: UInt32
    public let nlink: UInt32
    public let uid: UInt32
    public let gid: UInt32
    public let isDirectory: Bool
    public let isSymlink: Bool

    init(cAttr: plyfs_fskit_item_attr_t) {
        self.itemID = cAttr.item_id
        self.parentID = cAttr.parent_id
        self.size = cAttr.size
        self.blocks = cAttr.blocks
        self.atimeNs = cAttr.atime_ns
        self.mtimeNs = cAttr.mtime_ns
        self.ctimeNs = cAttr.ctime_ns
        self.mode = cAttr.mode
        self.nlink = cAttr.nlink
        self.uid = cAttr.uid
        self.gid = cAttr.gid
        self.isDirectory = cAttr.is_dir != 0
        self.isSymlink = cAttr.is_symlink != 0
    }
}

public struct PlyFSDirEntry: Equatable {
    public let name: String
    public let itemID: UInt64
    public let nextCookie: UInt64
    public let size: UInt64
    public let mode: UInt32
    public let isDirectory: Bool
    public let isSymlink: Bool
}

public final class PlyFSVolumeBridge {
    public static let rootID: UInt64 = 2

    private var handle: OpaquePointer?

    public static func probe(path: String) throws -> String {
        var buf = [CChar](repeating: 0, count: 128)
        let rc = path.withCString { cPath in
            plyfs_fskit_probe(cPath, &buf, buf.count)
        }
        guard rc == UInt32(PLYFS_OK) else {
            throw PlyFSBridgeError(cError: rc)
        }
        return String(cString: buf)
    }

    public init(path: String, formatHint: String? = nil, upperDir: String? = nil) throws {
        var vol: OpaquePointer?
        let rc: plyfs_error_t = path.withCString { cPath in
            let openWithHint: (UnsafePointer<CChar>?) -> plyfs_error_t = { cHint in
                if let upper = upperDir {
                    return upper.withCString { cUpper in
                        plyfs_fskit_open_cow(cPath, cHint, cUpper, &vol)
                    }
                }
                return plyfs_fskit_open(cPath, cHint, &vol)
            }
            if let hint = formatHint {
                return hint.withCString { openWithHint($0) }
            }
            return openWithHint(nil)
        }
        guard rc == UInt32(PLYFS_OK), let opened = vol else {
            throw PlyFSBridgeError(cError: rc)
        }
        self.handle = opened
    }

    deinit {
        close()
    }

    public func close() {
        if let h = handle {
            _ = plyfs_fskit_close(h)
            handle = nil
        }
    }

    public var detectedFormat: String {
        guard let h = handle, let cStr = plyfs_fskit_detected_format(h) else {
            return ""
        }
        return String(cString: cStr)
    }

    public var isWritable: Bool {
        guard let h = handle else { return false }
        return plyfs_fskit_is_writable(h) != 0
    }

    public var activeInodeCount: Int {
        guard let h = handle else { return 0 }
        return Int(plyfs_fskit_active_inode_count(h))
    }

    public func getattr(itemID: UInt64) throws -> PlyFSItemAttributes {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        var attr = plyfs_fskit_item_attr_t()
        let rc = plyfs_fskit_getattr(h, itemID, &attr)
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return PlyFSItemAttributes(cAttr: attr)
    }

    public func lookup(parentID: UInt64, name: String) throws -> PlyFSItemAttributes {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        var attr = plyfs_fskit_item_attr_t()
        let rc = name.withCString { cName in
            plyfs_fskit_lookup(h, parentID, cName, &attr)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return PlyFSItemAttributes(cAttr: attr)
    }

    public func readdir(
        dirID: UInt64,
        startCookie: UInt64 = 0,
        limit: Int? = nil
    ) throws -> (entries: [PlyFSDirEntry], eof: Bool) {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }

        final class Collector {
            var entries: [PlyFSDirEntry] = []
            let limit: Int?
            init(limit: Int?) { self.limit = limit }
        }
        let collector = Collector(limit: limit)
        let unmanaged = Unmanaged.passRetained(collector)
        defer { unmanaged.release() }

        var eofFlag: Int32 = 0
        let rc = plyfs_fskit_readdir(
            h,
            dirID,
            startCookie,
            { rawEntry, userData in
                guard let rawEntry = rawEntry, let userData = userData else { return 0 }
                let box = Unmanaged<Collector>.fromOpaque(userData).takeUnretainedValue()
                let name = rawEntry.pointee.name.map { String(cString: $0) } ?? ""
                box.entries.append(
                    PlyFSDirEntry(
                        name: name,
                        itemID: rawEntry.pointee.item_id,
                        nextCookie: rawEntry.pointee.next_cookie,
                        size: rawEntry.pointee.size,
                        mode: rawEntry.pointee.mode,
                        isDirectory: rawEntry.pointee.is_dir != 0,
                        isSymlink: rawEntry.pointee.is_symlink != 0
                    )
                )
                if let maxCount = box.limit, box.entries.count >= maxCount {
                    return 1
                }
                return 0
            },
            unmanaged.toOpaque(),
            &eofFlag
        )
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return (collector.entries, eofFlag != 0)
    }

    public func read(itemID: UInt64, offset: UInt64, length: Int) throws -> Data {
        guard let h = handle, length >= 0 else { throw PlyFSBridgeError.invalidArgument }
        if length == 0 { return Data() }
        var buffer = Data(count: length)
        var bytesRead: Int = 0
        let rc: plyfs_error_t = buffer.withUnsafeMutableBytes { rawBuf in
            plyfs_fskit_read(h, itemID, offset, rawBuf.baseAddress, length, &bytesRead)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        if bytesRead < length {
            buffer.removeSubrange(bytesRead..<length)
        }
        return buffer
    }

    public func create(parentID: UInt64, name: String, mode: UInt32 = 0o644) throws -> PlyFSItemAttributes {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        var attr = plyfs_fskit_item_attr_t()
        let rc = name.withCString { cName in
            plyfs_fskit_create(h, parentID, cName, mode, &attr)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return PlyFSItemAttributes(cAttr: attr)
    }

    public func mkdir(parentID: UInt64, name: String, mode: UInt32 = 0o755) throws -> PlyFSItemAttributes {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        var attr = plyfs_fskit_item_attr_t()
        let rc = name.withCString { cName in
            plyfs_fskit_mkdir(h, parentID, cName, mode, &attr)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return PlyFSItemAttributes(cAttr: attr)
    }

    @discardableResult
    public func write(itemID: UInt64, offset: UInt64, data: Data) throws -> Int {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        var written: Int = 0
        let rc: plyfs_error_t = data.withUnsafeBytes { rawBuf in
            plyfs_fskit_write(h, itemID, offset, rawBuf.baseAddress, data.count, &written)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
        return written
    }

    public func truncate(itemID: UInt64, newSize: UInt64) throws {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        let rc = plyfs_fskit_truncate(h, itemID, newSize)
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
    }

    public func unlink(parentID: UInt64, name: String) throws {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        let rc = name.withCString { cName in
            plyfs_fskit_unlink(h, parentID, cName)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
    }

    public func rmdir(parentID: UInt64, name: String) throws {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        let rc = name.withCString { cName in
            plyfs_fskit_rmdir(h, parentID, cName)
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
    }

    public func rename(srcParentID: UInt64, srcName: String, dstParentID: UInt64, dstName: String) throws {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        let rc = srcName.withCString { cSrc in
            dstName.withCString { cDst in
                plyfs_fskit_rename(h, srcParentID, cSrc, dstParentID, cDst)
            }
        }
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
    }

    public func reclaim(itemID: UInt64) throws {
        guard let h = handle else { throw PlyFSBridgeError.invalidArgument }
        let rc = plyfs_fskit_reclaim(h, itemID)
        guard rc == UInt32(PLYFS_OK) else { throw PlyFSBridgeError(cError: rc) }
    }
}
