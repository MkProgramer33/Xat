import XCTest
@testable import xat

@MainActor
private func cleanDevice() -> IntegrityEnvironment {
    IntegrityEnvironment(
        isSimulator: false,
        isAppOnMac: false,
        processFlags: { 0 },
        fileExists: { _ in false },
        canCreateFile: { _ in false },
        isWritable: { _ in false },
        canOpenURL: { _ in false },
        loadedImages: { ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit"] },
        environmentVariables: { ["HOME": "/var/mobile"] },
        bundleIdentifier: { "kalokagathia.xat" },
        provisioningProfile: { nil }
    )
}

private func profile(team: String) -> Data {
    var data = Data([0x30, 0x82, 0x00, 0xff])
    data.append(Data("""
    <?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0"><dict><key>TeamIdentifier</key><array><string>\(team)</string></array></dict></plist>
    """.utf8))
    data.append(Data([0x00, 0xa0, 0xff]))
    return data
}

@MainActor
final class IntegrityChecksTests: XCTestCase {
    private func run(_ change: (inout IntegrityEnvironment) -> Void = { _ in }) -> IntegrityReport {
        var environment = cleanDevice()
        change(&environment)
        return IntegrityChecks(environment: environment).run()
    }

    func testCleanDeviceHasNoFindings() {
        XCTAssertEqual(run(), IntegrityReport())
    }

    func testTracedFlag() {
        XCTAssertTrue(IntegrityChecks.isTraced(processFlags: 0x800))
        XCTAssertTrue(IntegrityChecks.isTraced(processFlags: 0x4804))
        XCTAssertFalse(IntegrityChecks.isTraced(processFlags: 0))
        XCTAssertFalse(IntegrityChecks.isTraced(processFlags: ~0x800))
    }

    func testDebugger() {
        XCTAssertEqual(run { $0.processFlags = { 0x800 } }.kinds, [.debugger])
        XCTAssertTrue(run { $0.processFlags = { nil } }.isClean)
    }

    func testEachJailbreakSignal() {
        XCTAssertEqual(run { $0.fileExists = { $0 == "/var/jb" } }.findings.map(\.detail), ["suspicious path exists: /var/jb"])
        for scheme in ["cydia", "sileo", "zbra"] {
            XCTAssertEqual(run { $0.canOpenURL = { $0.scheme == scheme } }.findings.map(\.detail), ["URL scheme can be opened: \(scheme)"])
        }
        XCTAssertEqual(run { $0.canCreateFile = { $0.hasPrefix("/private/") } }.findings.map(\.detail), ["wrote outside the sandbox"])
        XCTAssertEqual(run { $0.isWritable = { $0 == "/" } }.findings.map(\.detail), ["/ is writable"])
    }

    func testJailbreakChecksAreSkippedOnSimulatorAndMac() {
        for onSimulator in [true, false] {
            let report = run {
                $0.isSimulator = onSimulator
                $0.isAppOnMac = !onSimulator
                $0.fileExists = { _ in XCTFail("must not probe"); return true }
                $0.canCreateFile = { _ in XCTFail("must not probe"); return true }
                $0.isWritable = { _ in true }
                $0.canOpenURL = { _ in true }
            }
            XCTAssertTrue(report.isClean)
        }
    }

    func testQueriedSchemesAreDeclaredInInfoPlist() {
        let declared = Bundle.main.object(forInfoDictionaryKey: "LSApplicationQueriesSchemes") as? [String]
        XCTAssertEqual(Set(declared ?? []), Set(IntegrityChecks.jailbreakURLSchemes))
    }

    func testHookLibraries() {
        let hostile = [
            "/usr/lib/frida/frida-agent.dylib",
            "/private/var/containers/Bundle/Application/X/xat.app/Frameworks/FridaGadget.dylib",
            "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
            "/var/jb/usr/lib/libsubstitute.dylib",
            "/usr/lib/libhooker.dylib",
            "/var/jb/usr/lib/libellekit.dylib",
            "/usr/lib/TweakInject.dylib",
            "/usr/lib/libcycript.dylib",
            "/Library/MobileSubstrate/DynamicLibraries/SSLKillSwitch2.dylib",
        ]
        XCTAssertEqual(IntegrityChecks.hookLibraries(in: cleanDevice().loadedImages() + hostile), hostile)
        XCTAssertEqual(run { $0.loadedImages = { [hostile[0]] } }.kinds, [.injectedLibrary])
        // Only the file name counts, not a directory that happens to contain a marker.
        XCTAssertTrue(IntegrityChecks.hookLibraries(in: ["/Users/frida/App.app/App"]).isEmpty)
    }

    func testInsertedLibrariesEnvironment() {
        XCTAssertEqual(
            run { $0.environmentVariables = { ["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"] } }.kinds,
            [.injectionEnvironment]
        )
        XCTAssertTrue(run { $0.environmentVariables = { ["DYLD_INSERT_LIBRARIES": ""] } }.isClean)
    }

    func testBundleIdentifier() {
        XCTAssertEqual(run { $0.bundleIdentifier = { "evil.xat" } }.kinds, [.signature])
        XCTAssertEqual(run { $0.bundleIdentifier = { nil } }.kinds, [.signature])
    }

    func testSigningTeam() {
        XCTAssertTrue(run { $0.provisioningProfile = { profile(team: "7T2582687V") } }.isClean)
        XCTAssertEqual(
            run { $0.provisioningProfile = { profile(team: "ATTACKER00") } }.findings.map(\.detail),
            ["unexpected signing team: ATTACKER00"]
        )
        XCTAssertEqual(
            run { $0.provisioningProfile = { Data("garbage".utf8) } }.findings.map(\.detail),
            ["unreadable provisioning profile"]
        )
    }

    func testLiveSimulatorHasNoFalsePositives() throws {
        #if targetEnvironment(simulator)
        let report = IntegrityChecks(environment: .live).run()
        for finding in report.findings { print("live finding [\(finding.kind.rawValue)]: \(finding.detail)") }
        XCTAssertTrue(report.kinds.isDisjoint(with: [.jailbreak, .injectedLibrary, .signature]))
        XCTAssertNotNil(SystemProbe.processFlags())
        XCTAssertFalse(SystemProbe.loadedImages().isEmpty)
        #else
        throw XCTSkip("Simulator only")
        #endif
    }
}

@MainActor
final class SecurityPolicyTests: XCTestCase {
    private let dirty = IntegrityReport(findings: [IntegrityFinding(kind: .jailbreak, detail: "x")])
    private var next = IntegrityReport()
    private var checkCount = 0
    private var denyCount = 0

    private func policy(_ reaction: IntegrityReaction) -> SecurityPolicy {
        SecurityPolicy(
            reaction: reaction,
            check: { [unowned self] in checkCount += 1; return next },
            denyDebuggerAttachment: { [unowned self] in denyCount += 1 }
        )
    }

    func testDebugBuildsOnlyLog() {
        XCTAssertEqual(IntegrityReaction.buildDefault, .logOnly)
        next = dirty
        let policy = policy(.logOnly)
        XCTAssertEqual(policy.evaluate(), dirty)
        XCTAssertFalse(policy.showsWarning)
        XCTAssertTrue(policy.allowsSensitiveDataAccess)
    }

    func testWarnShowsDismissibleWarningWithoutRestricting() {
        let policy = policy(.warn)
        policy.evaluate()
        XCTAssertFalse(policy.showsWarning)
        next = dirty
        policy.evaluate()
        XCTAssertTrue(policy.showsWarning)
        XCTAssertTrue(policy.allowsSensitiveDataAccess)
        policy.dismissWarning()
        policy.evaluate()
        XCTAssertFalse(policy.showsWarning)
        next.findings.append(IntegrityFinding(kind: .debugger, detail: "y"))
        policy.evaluate()
        XCTAssertTrue(policy.showsWarning)
    }

    func testStrictRestrictsStickilyAndNotifiesOnce() {
        next = dirty
        let policy = policy(.restrict)
        var calls: [IntegrityReport] = []
        policy.onRestriction { calls.append($0) }
        policy.evaluate()
        next = IntegrityReport()
        policy.evaluate()
        XCTAssertFalse(policy.allowsSensitiveDataAccess)
        XCTAssertEqual(calls, [dirty])
        var late = 0
        policy.onRestriction { _ in late += 1 }
        XCTAssertEqual(late, 1)
    }

    func testStrictEvaluatesBeforeFirstAccess() {
        next = dirty
        let policy = policy(.restrict)
        XCTAssertFalse(policy.allowsSensitiveDataAccess)
        XCTAssertEqual(checkCount, 1)
    }

    func testStrictAllowsCleanDevice() {
        XCTAssertTrue(policy(.restrict).allowsSensitiveDataAccess)
    }

    func testAttachIsDeniedOnlyWithoutDebugger() {
        let policy = policy(.warn)
        next = IntegrityReport(findings: [IntegrityFinding(kind: .debugger, detail: "y")])
        policy.evaluate()
        XCTAssertEqual(denyCount, 0)
        next = dirty
        policy.evaluate()
        XCTAssertEqual(denyCount, 1)
    }
}
