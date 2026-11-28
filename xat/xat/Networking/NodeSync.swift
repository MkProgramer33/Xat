import Foundation

/// Anti-entropy with one node: compare inventories, push what it lacks, pull what we lack.
nonisolated enum NodeSync {
    /// Largest remote inventory considered in one round.
    static let maxInventory = 100_000
    /// Notes asked for at once. The node chooses the size of its answer, and 50 notes of
    /// the largest size still arrive well within the request timeout.
    static let pullBatch = 50

    /// What not to exchange with this node again. Forgotten when the node stops answering,
    /// since it may come back as a different instance.
    struct State: Equatable, Sendable {
        /// Ours that the node refused.
        var refusedByNode: Set<String> = []
        /// Announced by the node but never delivered as a valid note.
        var invalidFromNode: Set<String> = []
    }

    struct Plan: Equatable, Sendable {
        /// On both sides.
        var held: [String]
        var push: [String]
        var pull: [String]
    }

    struct Outcome: Sendable {
        var state: State
        var pushed = 0
        var pulled = 0
    }

    static func plan(local: [String], remote: [String], state: State) -> Plan {
        let remoteSet = Set(remote.prefix(maxInventory).filter(NoteHash.isValid))
        let localSet = Set(local)
        var seen: Set<String> = []
        return Plan(
            held: local.filter(remoteSet.contains),
            push: local.filter { !remoteSet.contains($0) && !state.refusedByNode.contains($0) },
            pull: remote.prefix(maxInventory).filter {
                remoteSet.contains($0) && !localSet.contains($0)
                    && !state.invalidFromNode.contains($0) && seen.insert($0).inserted
            }
        )
    }

    @concurrent
    static func round(
        node: String, transport: any NodeTransport, dag: DagStore, state: State
    ) async throws -> Outcome {
        let remote = try await transport.inventory()
        let plan = plan(local: try await dag.inventory(), remote: remote, state: state)
        await dag.markHeld(plan.held)
        var outcome = Outcome(state: state)

        for hashes in plan.push.chunked(NoteBatch.maxNotes) {
            for batch in NoteBatch.split(try await dag.notes(hashes)) {
                try Task.checkCancellation()
                let accepted = Set(try await transport.putNotes(batch.map(\.note)).accepted)
                let sent = batch.map(\.hash)
                await dag.markHeld(sent.filter(accepted.contains))
                outcome.state.refusedByNode.formUnion(sent.filter { !accepted.contains($0) })
                outcome.pushed += sent.count(where: accepted.contains)
            }
        }

        for hashes in plan.pull.chunked(pullBatch) {
            try Task.checkCancellation()
            let data = try await transport.notes(withHashes: hashes)
            let new = try await dag.insert(notesJSON: data, origin: .node(node))
            await dag.markHeld(new)
            outcome.state.invalidFromNode.formUnion(try await dag.missing(hashes))
            outcome.pulled += new.count
        }
        return outcome
    }
}
