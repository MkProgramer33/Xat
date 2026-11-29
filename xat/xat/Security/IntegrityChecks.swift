import Darwin
import Foundation
import MachO
import UIKit

// On-device integrity checks (spec §4.2).
//
// Honest framing: on a device the attacker controls, every check here can be patched out or
// the API under it hooked. They are deterrents that raise cost, not guarantees; the only
// non-patchable anchor is server-side attestation (§4.3).

nonisolated struct IntegrityFinding: Equatable, Sendable {
    enum Kind: String, CaseIterable, Sendable {
        case debugger
        case jailbreak
        case injectedLibrary
        case injectionEnvironment
        case signature
    }

    let kind: Kind
    let detail: String
}

nonisolated struct IntegrityReport: Equatable, Sendable {
    var findings: [IntegrityFinding] = []

    var isClean: Bool { findings.isEmpty }
    var kinds: Set<IntegrityFinding.Kind> { Set(findings.map(\.kind)) }
}

/// What the running app is expected to be.
nonisolated struct AppIdentity: Equatable, Sendable {
    var bundleIdentifier: String
    var teamIdentifier: String

    /// Must match PRODUCT_BUNDLE_IDENTIFIER and DEVELOPMENT_TEAM of the `xat` target.
    static let expected = AppIdentity(bundleIdentifier: "kalokagathia.xat", teamIdentifier: "7T2582687V")
}

/// Everything the checks read from the system, so that tests can inject fakes.
struct IntegrityEnvironment {
    /// The Simulator and iOS-apps-on-Mac see the Mac's file system, so the jailbreak
    /// heuristics are meaningless (and would false-positive) there.
    var isSimulator: Bool
    var isAppOnMac: Bool
    /// `kp_proc.p_flag` of this process; nil if it could not be queried.
    var processFlags: () -> Int32?
    var fileExists: (String) -> Bool
    /// Tries to create a file at the path, removing it again if that worked.
    var canCreateFile: (String) -> Bool
    var isWritable: (String) -> Bool
    var canOpenURL: (URL) -> Bool
    var loadedImages: () -> [String]
    var environmentVariables: () -> [String: String]
    var bundleIdentifier: () -> String?
    /// The embedded provisioning profile; nil on the Simulator and in App Store builds.
    var provisioningProfile: () -> Data?
}

extension IntegrityEnvironment {
    static var live: IntegrityEnvironment {
        #if targetEnvironment(simulator)
        let isSimulator = true
        #else
        let isSimulator = false
        #endif
        return IntegrityEnvironment(
            isSimulator: isSimulator,
            isAppOnMac: ProcessInfo.processInfo.isiOSAppOnMac,
            processFlags: SystemProbe.processFlags,
            fileExists: SystemProbe.fileExists,
            canCreateFile: SystemProbe.canCreateFile,
            isWritable: { access($0, W_OK) == 0 },
            canOpenURL: { UIApplication.shared.canOpenURL($0) },
            loadedImages: SystemProbe.loadedImages,
            environmentVariables: { ProcessInfo.processInfo.environment },
            bundleIdentifier: { Bundle.main.bundleIdentifier },
            provisioningProfile: {
                Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
                    .flatMap { try? Data(contentsOf: $0) }
            }
        )
    }
}

struct IntegrityChecks {
    /// `P_TRACED` in <sys/proc.h>: set while a debugger is attached.
    static let tracedFlag: Int32 = 0x0000_0800

    static let jailbreakPaths = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/bin/bash",
        "/usr/sbin/sshd",
        "/usr/libexec/cydia",
        "/etc/apt",
        "/private/var/lib/apt",
        "/private/var/lib/cydia",
        "/private/var/stash",
        "/private/var/jailbreak",
        "/var/jb",
    ]

    /// Must also be listed under LSApplicationQueriesSchemes in Info.plist.
    static let jailbreakURLSchemes = ["cydia", "sileo", "zbra"]

    /// Lowercase fragments of the file names of known hooking / instrumentation libraries.
    static let hookLibraryMarkers = [
        "frida",
        "substrate",
        "substitute",
        "libhooker",
        "ellekit",
        "tweakinject",
        "tweakloader",
        "cycript",
        "sslkillswitch",
    ]

    var environment: IntegrityEnvironment
    var identity: AppIdentity = .expected

    func run() -> IntegrityReport {
        IntegrityReport(findings: debuggerFindings() + jailbreakFindings() + injectionFindings() + signatureFindings())
    }

    // MARK: - Debugger

    static func isTraced(processFlags: Int32) -> Bool {
        processFlags & tracedFlag != 0
    }

    func debuggerFindings() -> [IntegrityFinding] {
        guard let flags = environment.processFlags(), Self.isTraced(processFlags: flags) else { return [] }
        return [IntegrityFinding(kind: .debugger, detail: "process is being traced (P_TRACED)")]
    }

    // MARK: - Jailbreak

    func jailbreakFindings() -> [IntegrityFinding] {
        guard !environment.isSimulator, !environment.isAppOnMac else { return [] }
        var details = Self.jailbreakPaths
            .filter(environment.fileExists)
            .map { "suspicious path exists: \($0)" }
        details += Self.jailbreakURLSchemes
            .filter { scheme in URL(string: "\(scheme)://").map(environment.canOpenURL) ?? false }
            .map { "URL scheme can be opened: \($0)" }
        let probe = "/private/xat-integrity-\(UUID().uuidString)"
        if environment.canCreateFile(probe) { details.append("wrote outside the sandbox") }
        if environment.isWritable("/") { details.append("/ is writable") }
        return details.map { IntegrityFinding(kind: .jailbreak, detail: $0) }
    }

    // MARK: - Injection

    static func hookLibraries(in images: [String]) -> [String] {
        images.filter { path in
            let name = (path as NSString).lastPathComponent.lowercased()
            return hookLibraryMarkers.contains { name.contains($0) }
        }
    }

    /// Note: Xcode and XCTest set `DYLD_INSERT_LIBRARIES` themselves, so this is expected
    /// in development runs.
    func injectionFindings() -> [IntegrityFinding] {
        var findings = Self.hookLibraries(in: environment.loadedImages())
            .map { IntegrityFinding(kind: .injectedLibrary, detail: "hooking library loaded: \($0)") }
        if let inserted = environment.environmentVariables()["DYLD_INSERT_LIBRARIES"], !inserted.isEmpty {
            findings.append(IntegrityFinding(kind: .injectionEnvironment, detail: "DYLD_INSERT_LIBRARIES=\(inserted)"))
        }
        return findings
    }

    // MARK: - Signature

    /// The team identifiers in a provisioning profile: a signed (CMS) blob with an XML
    /// plist inside. The CMS signature is NOT verified here; iOS does that at install.
    static func teamIdentifiers(inProvisioningProfile data: Data) -> [String]? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let plist = try? PropertyListSerialization.propertyList(
                  from: data.subdata(in: start.lowerBound..<end.upperBound), format: nil
              ) as? [String: Any]
        else { return nil }
        return plist["TeamIdentifier"] as? [String]
    }

    func signatureFindings() -> [IntegrityFinding] {
        var details: [String] = []
        let bundle = environment.bundleIdentifier()
        if bundle != identity.bundleIdentifier {
            details.append("unexpected bundle identifier: \(bundle ?? "none")")
        }
        // No profile is normal (Simulator, App Store), so only a present one is judged.
        if let profile = environment.provisioningProfile() {
            if let teams = Self.teamIdentifiers(inProvisioningProfile: profile) {
                if !teams.contains(identity.teamIdentifier) {
                    details.append("unexpected signing team: \(teams.joined(separator: ", "))")
                }
            } else {
                details.append("unreadable provisioning profile")
            }
        }
        return details.map { IntegrityFinding(kind: .signature, detail: $0) }
    }
}

/// The real system calls behind `IntegrityEnvironment.live`.
enum SystemProbe {
    static func processFlags() -> Int32? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&name, u_int(name.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
        return info.kp_proc.p_flag
    }

    static func fileExists(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 || FileManager.default.fileExists(atPath: path)
    }

    static func canCreateFile(_ path: String) -> Bool {
        let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard descriptor >= 0 else { return false }
        close(descriptor)
        unlink(path)
        return true
    }

    static func loadedImages() -> [String] {
        (0..<_dyld_image_count()).compactMap { index in
            _dyld_get_image_name(index).map { String(cString: $0) }
        }
    }

    /// `ptrace(PT_DENY_ATTACH)`: later attempts to attach a debugger fail. `ptrace` is not
    /// in the iOS SDK headers, so it is looked up at run time.
    ///
    /// Only call this when no debugger is attached: otherwise the kernel kills the process.
    /// Returns false if the call could not be made or failed.
    @discardableResult
    static func denyDebuggerAttachment() -> Bool {
        typealias Ptrace = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
        let denyAttach: CInt = 31 // PT_DENY_ATTACH
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }
        guard let symbol = dlsym(handle, "ptrace") else { return false }
        return unsafeBitCast(symbol, to: Ptrace.self)(denyAttach, 0, nil, 0) == 0
    }
}
