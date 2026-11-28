import Foundation
import Network
import os

nonisolated struct LANPeerStatus: Equatable, Identifiable, Sendable {
    /// The peer's node id.
    var id: String
    /// True if Bonjour sees it; false if only an address learned from a node led to it.
    var foundByBonjour: Bool
    var connectedSince: Date
    var lastReceived: Date
}

nonisolated struct LANSnapshot: Equatable, Sendable {
    /// "ip:port" of our listener, once it is up and the device has a LAN address.
    var address: String?
    var problem: String?
    var isRunning = false
    var peers: [LANPeerStatus] = []
}

nonisolated enum LANEvent: Sendable {
    case status(LANSnapshot)
    /// Public nodes a LAN peer told us about, as "host:port".
    case nodes([String])
}

/// Direct phone-to-phone gossip on the local network: advertises and browses
/// `_xat._tcp` with Bonjour and keeps one TCP connection per peer.
///
/// The link is neither encrypted nor authenticated. It carries what the public bulletin
/// board carries (ciphertext notes at unlinkable addresses), and every note is validated.
actor LANService {
    static let serviceType = "_xat._tcp"
    private static let maxConnections = 32
    private static let tick: Duration = .seconds(2)
    private static let announceInterval: TimeInterval = 10
    private static let helloTimeout: TimeInterval = 8
    private static let idleTimeout: TimeInterval = 35
    private static let redialInterval: TimeInterval = 5
    private static let directTargetLifetime: TimeInterval = 120

    private nonisolated final class Link {
        let id = UUID()
        let connection: NWConnection
        let isOutgoing: Bool
        /// Who we meant to reach, for outgoing connections.
        let target: String?
        /// Set by the peer's hello.
        var peerID: String?
        let opened = Date()
        var lastReceived = Date()
        var reader: Task<Void, Never>?
        var refused: Set<String> = []

        init(connection: NWConnection, isOutgoing: Bool, target: String?) {
            self.connection = connection
            self.isOutgoing = isOutgoing
            self.target = target
        }
    }

    private let nodeID: String
    private let dag: DagStore
    private let queue = DispatchQueue(label: "kalokagathia.xat.lan")
    private let log = Logger(subsystem: "kalokagathia.xat", category: "lan")

    private var isRunning = false
    private var listener: NWListener?
    private var browser: NWBrowser?
    private var links: [UUID: Link] = [:]
    /// Peers Bonjour currently sees, by node id (the service name).
    private var discovered: [String: (endpoint: NWEndpoint, since: Date)] = [:]
    /// Addresses of phones learned from public nodes.
    private var direct: [String: (endpoint: NWEndpoint, since: Date, expires: Date)] = [:]
    private var lastDial: [String: Date] = [:]
    private var nodes: [String] = []
    private var port: UInt16?
    private var listenerProblem: String?
    private var browserProblem: String?
    private var lastAnnouncement = Date.distantPast
    private var boardTask: Task<Void, Never>?
    private var tickTask: Task<Void, Never>?
    private var continuation: AsyncStream<LANEvent>.Continuation?
    private var published = LANSnapshot()

    init(nodeID: String, dag: DagStore) {
        self.nodeID = nodeID
        self.dag = dag
    }

    /// Status changes and learned nodes. One consumer: a new call ends the previous stream.
    func events() -> AsyncStream<LANEvent> {
        let (stream, continuation) = AsyncStream.makeStream(of: LANEvent.self)
        self.continuation?.finish()
        self.continuation = continuation
        continuation.yield(.status(published))
        return stream
    }

    // MARK: - Lifecycle

    func start() async {
        guard !isRunning else { return }
        isRunning = true
        let events = await dag.events()
        boardTask = Task { [weak self] in
            for await event in events {
                await self?.forward(event)
            }
        }
        startListener()
        startBrowser()
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.tick)
                guard !Task.isCancelled else { return }
                await self?.maintain()
            }
        }
        publishStatus()
    }

    func stop() {
        guard isRunning else { return }
        isRunning = false
        boardTask?.cancel()
        tickTask?.cancel()
        listener?.cancel()
        listener = nil
        browser?.cancel()
        browser = nil
        for id in Array(links.keys) { drop(id) }
        discovered = [:]
        direct = [:]
        lastDial = [:]
        port = nil
        listenerProblem = nil
        browserProblem = nil
        publishStatus()
    }

    private static func parameters() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 15
        tcp.connectionTimeout = 5
        let parameters = NWParameters(tls: nil, tcp: tcp)
        parameters.prohibitedInterfaceTypes = [.cellular]
        return parameters
    }

    private func startListener() {
        do {
            let listener = try NWListener(using: Self.parameters())
            listener.service = NWListener.Service(name: nodeID, type: Self.serviceType)
            listener.newConnectionHandler = { [weak self] connection in
                Task { await self?.accept(connection) }
            }
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                guard let listener else { return }
                Task { await self?.listenerChanged(listener, state) }
            }
            self.listener = listener
            listener.start(queue: queue)
        } catch {
            listenerProblem = "Can't listen: \(error.localizedDescription)"
        }
    }

    private func listenerChanged(_ changed: NWListener, _ state: NWListener.State) {
        guard changed === listener else { return }
        switch state {
        case .ready:
            port = changed.port?.rawValue
            listenerProblem = nil
        case .waiting(let error):
            listenerProblem = "Not advertising: \(error.localizedDescription)"
        case .failed(let error):
            log.error("Listener failed: \(error.localizedDescription, privacy: .public)")
            listenerProblem = "Not advertising: \(error.localizedDescription)"
            changed.cancel()
            listener = nil   // recreated at the next tick
            port = nil
        default:
            break
        }
        publishStatus()
    }

    private func startBrowser() {
        let browser = NWBrowser(for: .bonjour(type: Self.serviceType, domain: nil), using: Self.parameters())
        browser.browseResultsChangedHandler = { [weak self] _, _ in
            Task { await self?.refreshDiscovered() }
        }
        browser.stateUpdateHandler = { [weak self, weak browser] state in
            guard let browser else { return }
            Task { await self?.browserChanged(browser, state) }
        }
        self.browser = browser
        browser.start(queue: queue)
    }

    private func browserChanged(_ changed: NWBrowser, _ state: NWBrowser.State) {
        guard changed === browser else { return }
        switch state {
        case .ready:
            browserProblem = nil
        case .waiting(let error):
            browserProblem = "Can't search the network (\(error.localizedDescription)). "
                + "Check Settings → Privacy & Security → Local Network."
        case .failed(let error):
            log.error("Browser failed: \(error.localizedDescription, privacy: .public)")
            browserProblem = "Can't search the network: \(error.localizedDescription)"
            changed.cancel()
            browser = nil   // recreated at the next tick
        default:
            break
        }
        publishStatus()
    }

    private func refreshDiscovered() {
        guard isRunning, let browser else { return }
        var found: [String: (endpoint: NWEndpoint, since: Date)] = [:]
        for result in browser.browseResults {
            guard case .service(let name, _, _, _) = result.endpoint, name != nodeID else { continue }
            found[name] = (result.endpoint, discovered[name]?.since ?? Date())
        }
        discovered = found
        dialMissing()
        publishStatus()
    }

    // MARK: - Inputs from the app

    /// Public nodes to tell LAN peers about.
    func setNodes(_ nodes: [String]) {
        guard nodes != self.nodes else { return }
        self.nodes = nodes
        broadcast([.peers(nodes: nodes)])
    }

    /// Phones that a public node reported, as node id → "ip:port". Only addresses on our
    /// own subnets are tried.
    func offerDirect(_ phones: [String: String]) {
        let now = Date()
        let interfaces = LocalAddress.interfaces()
        for (id, address) in phones where id != nodeID {
            guard let target = LocalAddress.localTarget(address, interfaces: interfaces),
                  let port = NWEndpoint.Port(rawValue: target.port) else { continue }
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(target.host), port: port)
            direct[id] = (endpoint, direct[id]?.since ?? now, now + Self.directTargetLifetime)
        }
        if isRunning { dialMissing() }
    }

    // MARK: - Connections

    private func dialMissing() {
        let now = Date()
        direct = direct.filter { $0.value.expires > now }
        var targets = direct.mapValues { (endpoint: $0.endpoint, since: $0.since) }
        targets.merge(discovered) { _, bonjour in bonjour }
        for (peer, target) in targets {
            // The smaller id dials first; the other one only if that didn't happen.
            guard nodeID < peer || now.timeIntervalSince(target.since) > 4,
                  !links.values.contains(where: { $0.peerID == peer || $0.target == peer }),
                  now.timeIntervalSince(lastDial[peer] ?? .distantPast) >= Self.redialInterval,
                  links.count < Self.maxConnections
            else { continue }
            lastDial[peer] = now
            adopt(NWConnection(to: target.endpoint, using: Self.parameters()), isOutgoing: true, target: peer)
        }
    }

    private func accept(_ connection: NWConnection) {
        guard isRunning, links.count < Self.maxConnections else {
            connection.cancel()
            return
        }
        adopt(connection, isOutgoing: false, target: nil)
    }

    private func adopt(_ connection: NWConnection, isOutgoing: Bool, target: String?) {
        let link = Link(connection: connection, isOutgoing: isOutgoing, target: target)
        links[link.id] = link
        let id = link.id
        connection.stateUpdateHandler = { [weak self] state in
            Task { await self?.connectionChanged(id, state) }
        }
        connection.start(queue: queue)
    }

    private func connectionChanged(_ id: UUID, _ state: NWConnection.State) {
        guard let link = links[id] else { return }
        switch state {
        case .ready:
            guard link.reader == nil else { return }
            send([.hello(nodeID: nodeID)], on: link)
            link.reader = read(link.connection, id: id)
        case .waiting, .failed, .cancelled:
            drop(id)   // dialed again later
        default:
            break
        }
    }

    /// Handles one message at a time, which also pushes back on a peer that floods us.
    private func read(_ connection: NWConnection, id: UUID) -> Task<Void, Never> {
        Task { [weak self] in
            var decoder = LANFrameDecoder()
            do {
                while !Task.isCancelled {
                    decoder.append(try await connection.receiveChunk())
                    while let message = try decoder.next() {
                        guard await self?.handle(message, on: id) == true else { return }
                    }
                }
            } catch {
                // Closed or broken: either way the link is gone.
            }
            await self?.drop(id)
        }
    }

    /// Returns false once the link has been dropped.
    private func handle(_ message: LANMessage, on id: UUID) async -> Bool {
        guard let link = links[id] else { return false }
        link.lastReceived = Date()

        guard let peer = link.peerID else {
            guard case .hello(let peer) = message, !peer.isEmpty, peer.utf8.count <= 128, peer != nodeID else {
                drop(id)
                return false
            }
            return await introduce(link, as: peer)
        }

        if case .peers(let nodes) = message {
            continuation?.yield(.nodes(Array(nodes.prefix(NodeDirectory.maxLearned))))
            return true
        }
        do {
            let reply = try await LANExchange.reply(to: message, from: peer, dag: dag, refused: link.refused)
            guard links[id] != nil else { return false }
            link.refused.formUnion(reply.refused)
            send(reply.messages, on: link)
        } catch {
            log.error("Couldn't handle a LAN message: \(error.localizedDescription, privacy: .public)")
        }
        return true
    }

    private func introduce(_ link: Link, as peer: String) async -> Bool {
        link.peerID = peer
        // Both ends may have dialed at once. Both keep the connection dialed by the smaller
        // id, unless it has gone quiet; between two dialed the same way, the newer wins.
        let weDial = nodeID < peer
        for other in links.values where other.id != link.id && other.peerID == peer {
            let isFresh = Date().timeIntervalSince(other.lastReceived) < Self.announceInterval * 1.5
            if isFresh, other.isOutgoing == weDial, link.isOutgoing != weDial {
                drop(link.id)
                return false
            }
            drop(other.id)
        }
        log.info("LAN peer \(peer, privacy: .public) connected")
        publishStatus()
        let inventory = (try? await dag.inventory()) ?? []
        guard links[link.id] != nil else { return false }
        send([.peers(nodes: nodes)] + LANExchange.inventory(inventory), on: link)
        return true
    }

    private func drop(_ id: UUID) {
        guard let link = links.removeValue(forKey: id) else { return }
        link.reader?.cancel()
        link.connection.cancel()
        if let peer = link.peerID { log.info("LAN link to \(peer, privacy: .public) closed") }
        publishStatus()
    }

    // MARK: - Sending

    private func send(_ messages: [LANMessage], on link: Link) {
        let id = link.id
        for message in messages {
            guard let frame = try? LANCodec.encode(message) else { continue }
            link.connection.send(content: frame, completion: .contentProcessed { [weak self] error in
                guard error != nil else { return }
                Task { await self?.drop(id) }
            })
        }
    }

    private func broadcast(_ messages: [LANMessage], except: String? = nil) {
        for link in links.values where link.peerID != nil && link.peerID != except {
            send(messages, on: link)
        }
    }

    /// Our notes are pushed at once; notes from elsewhere are announced.
    private func forward(_ event: DagEvent) async {
        guard case .inserted(let hashes, let origin) = event,
              links.values.contains(where: { $0.peerID != nil }) else { return }
        switch origin {
        case .local:
            guard let notes = try? await dag.notes(hashes) else { return }
            broadcast(LANExchange.noteMessages(notes))
        case .node:
            broadcast(LANExchange.inventory(hashes))
        case .lan(let source):
            broadcast(LANExchange.inventory(hashes), except: source)
        }
    }

    // MARK: - Housekeeping

    private func maintain() async {
        guard isRunning else { return }
        if listener == nil { startListener() }
        if browser == nil { startBrowser() }
        let now = Date()
        for link in Array(links.values) {
            let expired = link.peerID == nil
                ? now.timeIntervalSince(link.opened) > Self.helloTimeout
                : now.timeIntervalSince(link.lastReceived) > Self.idleTimeout
            if expired { drop(link.id) }
        }
        if now.timeIntervalSince(lastAnnouncement) >= Self.announceInterval {
            lastAnnouncement = now
            if let inventory = try? await dag.inventory() {
                broadcast(LANExchange.inventory(inventory))
            }
        }
        refreshDiscovered()
    }

    private func publishStatus() {
        var peers: [String: LANPeerStatus] = [:]
        for link in links.values {
            guard let id = link.peerID else { continue }
            peers[id] = LANPeerStatus(
                id: id, foundByBonjour: discovered[id] != nil,
                connectedSince: link.opened, lastReceived: link.lastReceived
            )
        }
        let host = port == nil ? nil : LocalAddress.preferred()
        let snapshot = LANSnapshot(
            address: host.flatMap { host in port.map { "\(host):\($0)" } },
            problem: browserProblem ?? listenerProblem,
            isRunning: isRunning,
            peers: peers.values.sorted { $0.id < $1.id }
        )
        guard snapshot != published else { return }
        published = snapshot
        continuation?.yield(.status(snapshot))
    }
}

private extension NWConnection {
    /// The next bytes of the stream; throws once it is closed.
    nonisolated func receiveChunk() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else if let error {
                    continuation.resume(throwing: error)
                } else if isComplete {
                    continuation.resume(throwing: CancellationError())
                } else {
                    continuation.resume(returning: Data())
                }
            }
        }
    }
}
