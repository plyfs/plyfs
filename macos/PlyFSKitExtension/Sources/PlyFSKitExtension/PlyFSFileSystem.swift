import Foundation

#if canImport(FSKit) && PLYFS_ENABLE_FSKIT_MODULE
import FSKit

/// Apple FSKit (macOS 15.4+) kext-less unary filesystem extension entry point.
///
/// Enable `-Xswiftc -DPLYFS_ENABLE_FSKIT_MODULE` when building inside an Xcode
/// App Extension target (`com.apple.fskit.fsmodule`) signed with an Apple
/// Developer ID and App Sandbox entitlements (`PlyFSKit.entitlements`).
@available(macOS 15.4, *)
public final class PlyFSUnaryFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    public func probeResource(
        resource: FSResource,
        replyHandler reply: @escaping (FSProbeResult?, Error?) -> Void
    ) {
        guard let pathResource = resource as? FSPathURLResource else {
            reply(.notRecognized, nil)
            return
        }
        do {
            let fmt = try PlyFSVolumeBridge.probe(path: pathResource.url.path)
            let name = "PlyFS (\(fmt))"
            reply(.usable(name: name, containerID: FSContainerIdentifier(uuid: UUID())), nil)
        } catch {
            reply(.notRecognized, nil)
        }
    }

    public func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping (FSVolume?, Error?) -> Void
    ) {
        guard let pathResource = resource as? FSPathURLResource else {
            reply(nil, POSIXError(.EINVAL))
            return
        }
        do {
            let bridge = try PlyFSVolumeBridge(path: pathResource.url.path)
            let volume = PlyFSVolume(
                volumeID: FSVolume.Identifier(uuid: UUID()),
                volumeName: FSFileName(string: pathResource.url.lastPathComponent),
                bridge: bridge
            )
            reply(volume, nil)
        } catch {
            reply(nil, POSIXError(.EIO))
        }
    }

    public func unloadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping (Error?) -> Void
    ) {
        reply(nil)
    }
}

@available(macOS 15.4, *)
public final class PlyFSVolume: FSVolume {
    private let bridge: PlyFSVolumeBridge

    init(volumeID: FSVolume.Identifier, volumeName: FSFileName, bridge: PlyFSVolumeBridge) {
        self.bridge = bridge
        super.init(volumeID: volumeID, volumeName: volumeName)
    }
}
#endif
