import Observation
import SwiftUI
import os

/// How the app reacts to integrity findings. Findings are always logged.
nonisolated enum IntegrityReaction: Equatable, Sendable {
    /// Log only.
    case logOnly
    /// Log and show a non-blocking warning.
    case warn
    /// Strict mode: log, warn, and deny access to sensitive data for the rest of the
    /// process (`allowsSensitiveDataAccess` and the restriction handlers).
    case restrict

    #if DEBUG
    static let buildDefault = IntegrityReaction.logOnly
    #else
    /// The one-line policy switch for Release builds: `.warn` or `.restrict`. Warning is
    /// the default because a false positive must not lock a user out of their messages.
    static let buildDefault = IntegrityReaction.warn
    #endif
}

/// The one place that runs the integrity checks and decides what to do about them.
@Observable
final class SecurityPolicy {
    static let shared: SecurityPolicy = {
        #if DEBUG
        let denyAttach: (() -> Void)? = nil
        #else
        let denyAttach: (() -> Void)? = { SystemProbe.denyDebuggerAttachment() }
        #endif
        let checks = IntegrityChecks(environment: .live)
        return SecurityPolicy(reaction: .buildDefault, check: checks.run, denyDebuggerAttachment: denyAttach)
    }()

    /// Whether keys and saved messages may be unlocked. Storage code should ask this
    /// before touching them; only strict mode ever answers false.
    static var allowsSensitiveDataAccess: Bool { shared.allowsSensitiveDataAccess }

    let reaction: IntegrityReaction
    /// The latest report; nil until the first evaluation.
    private(set) var report: IntegrityReport?
    /// Set by strict mode. It stays set until the process ends, even if a later check is clean.
    private(set) var isRestricted = false
    private var dismissedKinds: Set<IntegrityFinding.Kind> = []

    @ObservationIgnored private let check: () -> IntegrityReport
    @ObservationIgnored private let denyDebuggerAttachment: (() -> Void)?
    @ObservationIgnored private var restrictionHandlers: [(IntegrityReport) -> Void] = []
    @ObservationIgnored private let log = Logger(subsystem: "kalokagathia.xat", category: "integrity")

    init(
        reaction: IntegrityReaction,
        check: @escaping () -> IntegrityReport,
        denyDebuggerAttachment: (() -> Void)? = nil
    ) {
        self.reaction = reaction
        self.check = check
        self.denyDebuggerAttachment = denyDebuggerAttachment
    }

    // As in ChatStore: avoids the back-deployed isolated deinit crash below iOS 18.4.
    nonisolated deinit {}

    /// In strict mode this runs the checks first if they have not run yet, so that storage
    /// opened early in the launch is still gated.
    var allowsSensitiveDataAccess: Bool {
        if reaction == .restrict, report == nil { evaluate() }
        return !isRestricted
    }

    /// Whether the warning banner should be on screen.
    var showsWarning: Bool {
        guard reaction != .logOnly, let report else { return false }
        return !report.kinds.subtracting(dismissedKinds).isEmpty
    }

    /// Hides the warning until a new kind of problem shows up.
    func dismissWarning() {
        dismissedKinds.formUnion(report?.kinds ?? [])
    }

    /// Calls `handler` once when access becomes restricted (immediately if it already is),
    /// e.g. to wipe sessions held in memory.
    func onRestriction(_ handler: @escaping (IntegrityReport) -> Void) {
        if isRestricted, let report {
            handler(report)
        } else {
            restrictionHandlers.append(handler)
        }
    }

    /// Runs the checks and applies the reaction. Call at launch and on returning to the
    /// foreground.
    @discardableResult
    func evaluate() -> IntegrityReport {
        let latest = check()
        report = latest
        if latest.isClean {
            log.notice("integrity check: clean")
        } else {
            for finding in latest.findings {
                log.error("integrity finding [\(finding.kind.rawValue, privacy: .public)]: \(finding.detail, privacy: .public)")
            }
        }
        // PT_DENY_ATTACH kills an already traced process; in that case only report it.
        if !latest.kinds.contains(.debugger) { denyDebuggerAttachment?() }
        if reaction == .restrict, !latest.isClean, !isRestricted {
            isRestricted = true
            log.fault("integrity policy: access to sensitive data is now restricted")
            let handlers = restrictionHandlers
            restrictionHandlers = []
            handlers.forEach { $0(latest) }
        }
        return latest
    }
}

extension View {
    /// Shows the policy's non-blocking warning above this view.
    func integrityWarning(_ policy: SecurityPolicy) -> some View {
        // Stacked rather than overlaid: a safe area inset covers large navigation titles.
        VStack(spacing: 0) {
            if policy.showsWarning {
                IntegrityWarningBanner(policy: policy)
            }
            self
        }
    }
}

private struct IntegrityWarningBanner: View {
    let policy: SecurityPolicy

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.shield.fill")
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("This device may not be secure").font(.headline)
                Text(policy.isRestricted
                    ? "Access to your protected data has been restricted."
                    : "Signs of tampering were detected. Your messages could be exposed.")
                    .font(.footnote)
            }
            Spacer(minLength: 0)
            Button("Dismiss", systemImage: "xmark") { policy.dismissWarning() }
                .labelStyle(.iconOnly)
        }
        .foregroundStyle(.white)
        .padding()
        .background(.red)
    }
}
