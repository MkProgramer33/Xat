import Foundation
import Observation
import os

/// Keeps this phone's board in step with the network: every reachable public node, and
/// other phones on the LAN. Phones only dial out; nodes never connect to them.
@Observable
final class PeerManager {
    static let defaultSeed = "https://localhost:18000"
    static let registerInterval: TimeInterval = 30

    private static let seedsKey = "seedNodes"
    private static let knownKey = "knownNodes"
    private static let nodeIDKey = "nodeID"
    /// The single node URL of earlier versions.
    private static let legacyNodeKey = "nodeURL"

    private(set) var directory: NodeDirectory
    private(set) var lan = LANSnapshot()
    /// Random, persistent identifier of this installation.
    let nodeID: String

    @ObservationIgnored private let dag: DagStore
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let makeTransport: (URL) -> any NodeTransport
    @ObservationIgnored private let lanService: LANService?
    @ObservationIgnored private var transports: [String: any NodeTransport] = [:]
    @ObservationIgnored private var syncStates: [String: NodeSync.State] = [:]
    @ObservationIgnored private var contacts: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var loop: Task<Void, Never>?
    @ObservationIgnored private var lanEvents: Task<Void, Never>?
    @ObservationIgnored private var lanControl: Task<Void, Never>?
    @ObservationIgnored private let log = Logger(subsystem: "kalokagathia.xat", category: "peers")

    init(
        dag: DagStore,
        defaults: UserDefaults = .standard,
        enableLAN: Bool = true,
        makeTransport: @escaping (URL) -> any NodeTransport = { NodeClient(baseURL: $0) }
    ) {
        self.dag = dag
        self.defaults = defaults
        self.makeTransport = makeTransport

        let nodeID: String
        if let saved = defaults.string(forKey: Self.nodeIDKey) {
            nodeID = saved
        } else {
            nodeID = UUID().uuidString.lowercased()
            defaults.set(nodeID, forKey: Self.nodeIDKey)
        }
        self.nodeID = nodeID
        lanService = enableLAN ? LANService(nodeID: nodeID, dag: dag) : nil

        var seeds = defaults.stringArray(forKey: Self.seedsKey)
        if seeds == nil, let old = defaults.string(forKey: Self.legacyNodeKey) {
            seeds = [old]
            defaults.set(seeds, forKey: Self.seedsKey)
            defaults.removeObject(forKey: Self.legacyNodeKey)
        }
        let history = defaults.data(forKey: Self.knownKey)
            .flatMap { try? JSONDecoder().decode([NodeRecord].self, from: $0) }
        directory = NodeDirectory(
            seeds: (seeds ?? [Self.defaultSeed]).compactMap(NodeAddress.parse),
            history: history ?? []
        )
    }

    // Without this the deinit is main-actor isolated, and the back-deployed isolated
    // deinit (targets below iOS 18.4) crashes when the object is released.
    nonisolated deinit {}

    var seeds: [NodeRecord] { directory.sorted.filter(\.isSeed) }
    var reachableNodes: Int { directory.records.values.count(where: \.isReachable) }

    // MARK: - Lifecycle

    /// Call when the app becomes active.
    func start() {
        guard loop == nil else { return }
        directory.resetBackoff()
        startLAN()
        loop = Task { [weak self] in
            while !Task.isCancelled {
                self?.contactDueNodes()
                try? await Task.sleep(for: .milliseconds(500))
            }
        }
    }

    /// Call when the app goes to the background, where iOS suspends networking.
    func stop() {
        loop?.cancel()
        loop = nil
        contacts.values.forEach { $0.cancel() }
        contacts = [:]
        stopLAN()
        saveNodes()
    }

    // MARK: - Nodes

    /// Contacts each due node in its own task, so a slow or dead one delays nobody.
    private func contactDueNodes() {
        for record in directory.due(at: Date()).shuffled() where contacts[record.id] == nil {
            contacts[record.id] = Task { [weak self] in
                await self?.contact(record.id)
                // A cancelled task's slot may already belong to its successor.
                if !Task.isCancelled { self?.contacts[record.id] = nil }
            }
        }
    }

    /// Registers if it is time to, then synchronises.
    private func contact(_ id: String) async {
        guard let record = directory.records[id] else { return }
        let transport = transports[id] ?? makeTransport(record.url)
        transports[id] = transport
        do {
            var registered = false
            if record.lastRegistration.map({ Date().timeIntervalSince($0) >= Self.registerInterval }) ?? true {
                let list = try await transport.register(
                    Registration(addr: lan.address ?? "none", node_id: nodeID)
                )
                try Task.checkCancellation()
                learn(list.peers, from: record.url)
                registered = true
            }
            let outcome = try await NodeSync.round(
                node: record.hostPort, transport: transport, dag: dag,
                state: syncStates[id] ?? NodeSync.State()
            )
            try Task.checkCancellation()
            guard directory.records[id] != nil else { return }
            syncStates[id] = outcome.state
            let firstSuccess = !record.isReachable
            directory.succeeded(id, at: Date(), registered: registered)
            // Saved every registration too, so the "last success" survives being killed.
            if firstSuccess || registered { saveNodes() }
            if firstSuccess {
                log.info("Node \(record.hostPort, privacy: .public) reachable")
                shareNodes()
            }
        } catch {
            guard !Task.isCancelled, directory.records[id] != nil else { return }
            if record.failures == 0 {
                log.info("Node \(record.hostPort, privacy: .public) unreachable: \(error.localizedDescription, privacy: .public)")
            }
            syncStates[id] = nil
            transports[id] = nil
            directory.failed(id, error: error.localizedDescription, at: Date())
        }
    }

    /// Merges a node's peer list: nodes to sync with, phones to try on the LAN.
    private func learn(_ peers: [PeerInfo], from source: URL) {
        if directory.learn(peers.filter { $0.kind == "node" }.map(\.addr), from: source) {
            saveNodes()
            shareNodes()
        }
        var phones: [String: String] = [:]
        for peer in peers where peer.kind == "phone" && peer.node_id != nodeID && peer.addr != "none" {
            phones[peer.node_id] = peer.addr
        }
        if let lanService, !phones.isEmpty {
            Task { await lanService.offerDirect(phones) }
        }
    }

    // MARK: - Settings

    func addSeed(_ text: String) throws {
        guard let url = NodeAddress.parse(text) else { throw NodeError.invalidURL }
        setSeeds(seeds.map(\.url) + [url])
    }

    func removeSeed(_ id: String) {
        setSeeds(seeds.filter { $0.id != id }.map(\.url))
    }

    func useDefaultSeed() {
        setSeeds([NodeAddress.parse(Self.defaultSeed)!])
    }

    func forget(_ id: String) {
        directory.forget(id)
        drop(id)
        saveNodes()
        shareNodes()
    }

    private func setSeeds(_ urls: [URL]) {
        directory.setSeeds(urls)
        defaults.set(seeds.map(\.id), forKey: Self.seedsKey)
        for id in transports.keys where directory.records[id] == nil { drop(id) }
        saveNodes()
        shareNodes()
    }

    private func drop(_ id: String) {
        contacts.removeValue(forKey: id)?.cancel()
        transports[id] = nil
        syncStates[id] = nil
    }

    private func saveNodes() {
        defaults.set(try? JSONEncoder().encode(directory.sorted), forKey: Self.knownKey)
    }

    // MARK: - LAN

    private func startLAN() {
        guard let lanService else { return }
        lanEvents = Task { [weak self] in
            for await event in await lanService.events() {
                self?.handle(event)
            }
        }
        controlLAN { await lanService.start() }
        shareNodes()
    }

    private func stopLAN() {
        guard let lanService else { return }
        lanEvents?.cancel()
        lanEvents = nil
        controlLAN { await lanService.stop() }
        lan = LANSnapshot()
    }

    /// Runs start and stop requests one after another.
    private func controlLAN(_ action: @escaping @Sendable () async -> Void) {
        let previous = lanControl
        lanControl = Task {
            await previous?.value
            await action()
        }
    }

    private func handle(_ event: LANEvent) {
        switch event {
        case .status(let snapshot):
            if snapshot.address != lan.address { directory.resetRegistrations() }
            lan = snapshot
        case .nodes(let addresses):
            if directory.learn(addresses, from: nil) {
                saveNodes()
                shareNodes()
            }
        }
    }

    /// Tells LAN peers which public nodes we know.
    private func shareNodes() {
        guard let lanService else { return }
        let nodes = directory.sorted.filter { $0.isSeed || $0.lastSuccess != nil }.map(\.hostPort)
        Task { await lanService.setNodes(nodes) }
    }
}
