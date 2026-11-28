import XCTest

/// Two-simulator test of the peer-to-peer network. `xat/scripts/e2e_p2p.sh` runs one
/// method per simulator, both at once, and kills and restarts nodes between the steps.
/// The two sides meet the script at checkpoints (files in `E2E_DIR`).
/// They are skipped unless that script sets `E2E_DIR`.
@MainActor
final class EndToEndTests: XCTestCase {
    private var app: XCUIApplication!
    private let environment = ProcessInfo.processInfo.environment
    private var side = ""
    private var chat = ""

    private let seed = "localhost:18000"
    private let others = ["localhost:18001", "localhost:18002"]
    private var allNodes: [String] { [seed] + others }
    private let established = "Secure session established"
    private let fromInviter = [
        "A1 all nodes up secret", "A2 seed node dead secret", "A3 only the lan secret", "A4 after relaunch secret",
    ]
    private let fromJoiner = [
        "B1 hi through nodes secret", "B2 still flowing secret", "B3 phone to phone secret", "B4 back again secret",
    ]

    override func setUp() async throws {
        try XCTSkipUnless(environment["E2E_DIR"] != nil, "Run through xat/scripts/e2e_p2p.sh")
        continueAfterFailure = false
        app = XCUIApplication()
    }

    func testInviterCreatesInvite() throws {
        launch()
        tapNewChat("Create invite")
        type("Bruno", into: app.textFields["Contact nickname"])
        tapFrontmost("Create invite")
        let copy = app.buttons["Copy"]
        XCTAssertTrue(copy.waitForExistence(timeout: 10))
        copy.tap()
        XCTAssertTrue(app.buttons["Copied"].waitForExistence(timeout: 5))
        app.buttons["Open chat"].tap()
        expectText("Waiting for your contact to join…")
    }

    func testInviter() throws {
        side = "A"
        chat = "Bruno"
        launch()
        openChat()
        expectText(established, timeout: 240)

        // a) every node up
        send(fromInviter[0])
        expectText(fromJoiner[0])
        waitForSent()
        peers("a", expecting: [seed: true, others[0]: true, others[1]: true], lan: true)
        shot("a-chat")
        checkpoint("a")

        // b) the seed is dead
        peers("b", expecting: [seed: false, others[0]: true, others[1]: true], lan: true)
        send(fromInviter[1])
        expectText(fromJoiner[1])
        waitForSent()
        shot("b-chat")
        checkpoint("b")

        // c) every node is dead
        peers("c", expecting: [seed: false, others[0]: false, others[1]: false], lan: true)
        // Leaving the app stops the network; coming back must reconnect over the LAN.
        XCUIDevice.shared.press(.home)
        Thread.sleep(forTimeInterval: 4)
        app.activate()
        XCTAssertTrue(app.staticTexts["End-to-end encrypted"].waitForExistence(timeout: 20))
        send(fromInviter[2])
        expectText(fromJoiner[2])
        waitForSent()
        shot("c-chat")
        checkpoint("c")

        // d) one node comes back
        peers("d", expecting: [seed: false, others[0]: false, others[1]: true], lan: true)
        checkpoint("d")

        // e) every node is dead and the contact relaunches
        expectText(fromJoiner[3], timeout: 240)
        send(fromInviter[3])
        waitForSent()
        shot("e-chat")
        peers("e", expecting: [seed: false, others[0]: false, others[1]: false], lan: true)
        checkpoint("e")
    }

    func testJoiner() throws {
        side = "B"
        chat = "Alice"
        launch()
        // Out of the box the app knows one seed only; the others come from peer exchange.
        openPeers()
        expectNode(seed, reachable: true)
        for node in others { expectNode(node, reachable: true) }
        XCTAssertTrue(app.staticTexts["Learned nodes"].firstMatch.exists
            || app.staticTexts["LEARNED NODES"].firstMatch.exists)
        closePeers()

        tapNewChat("Join with invite")
        type("Alice", into: app.textFields["Contact nickname"])
        let paste = app.buttons["Paste"].firstMatch
        XCTAssertTrue(paste.waitForExistence(timeout: 5))
        paste.tap()
        let join = app.buttons["Join"]
        expectEnabled(join)
        join.tap()
        expectText(established, timeout: 60)

        // a)
        expectText(fromInviter[0], timeout: 240)
        send(fromJoiner[0])
        waitForSent()
        peers("a", expecting: [seed: true, others[0]: true, others[1]: true], lan: true)
        shot("a-chat")
        checkpoint("a")

        // b)
        expectText(fromInviter[1], timeout: 240)
        send(fromJoiner[1])
        waitForSent()
        peers("b", expecting: [seed: false, others[0]: true, others[1]: true], lan: true)
        shot("b-chat")
        checkpoint("b")

        // c)
        expectText(fromInviter[2], timeout: 240)
        send(fromJoiner[2])
        waitForSent()
        peers("c", expecting: [seed: false, others[0]: false, others[1]: false], lan: true)
        shot("c-chat")
        checkpoint("c")

        // d)
        peers("d", expecting: [seed: false, others[0]: false, others[1]: true], lan: true)
        checkpoint("d")

        // e) relaunch with every node down: history from disk, the contact found by Bonjour
        app.terminate()
        launch()
        openChat()
        for text in fromInviter.prefix(3) + fromJoiner.prefix(3) { expectText(text, timeout: 10) }
        shot("e-history")
        send(fromJoiner[3])
        expectText(fromInviter[3], timeout: 90)
        waitForSent()
        shot("e-chat")
        peers("e", expecting: [seed: false, others[0]: false, others[1]: false], lan: true, bonjour: true)
        checkpoint("e")
    }

    // MARK: - Meeting the script

    /// Asks the script for a screenshot of what is on screen and waits for it.
    private func shot(_ name: String) {
        Thread.sleep(forTimeInterval: 1.0)   // let transitions finish
        signal("\(side)-\(name).shot", andWaitFor: "\(side)-\(name).done", timeout: 60)
    }

    /// Both sides are here; the script changes the network and lets them go on.
    private func checkpoint(_ step: String) {
        signal("\(side).\(step).reached", andWaitFor: "go.\(step)", timeout: 420)
    }

    private func signal(_ file: String, andWaitFor answer: String, timeout: TimeInterval) {
        guard let directory = environment["E2E_DIR"] else { return }
        let base = URL(filePath: directory)
        FileManager.default.createFile(atPath: base.appending(path: file).path, contents: nil)
        let path = base.appending(path: answer).path
        let deadline = Date().addingTimeInterval(timeout)
        while !FileManager.default.fileExists(atPath: path) {
            guard Date() < deadline else { return XCTFail("the script never answered \(file)") }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    // MARK: - Peers screen

    private func openPeers() {
        let settings = app.buttons["Settings"].firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 20))
        settings.tap()
        let link = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Network & peers'")).firstMatch
        XCTAssertTrue(link.waitForExistence(timeout: 10))
        link.tap()
        XCTAssertTrue(app.navigationBars["Network"].waitForExistence(timeout: 10))
    }

    private func closePeers() {
        app.navigationBars["Network"].buttons.firstMatch.tap()
        let cancel = app.buttons["Cancel"].firstMatch
        XCTAssertTrue(cancel.waitForExistence(timeout: 10))
        cancel.tap()
        XCTAssertTrue(cancel.waitForNonExistence(timeout: 10))
    }

    /// From a chat: waits on the peers screen for the expected state, captures it, and
    /// comes back to the chat.
    private func peers(_ step: String, expecting nodes: [String: Bool], lan: Bool, bonjour: Bool = false) {
        leaveChat()
        openPeers()
        for node in allNodes { expectNode(node, reachable: nodes[node] ?? false) }
        if lan {
            let text = bonjour ? "found by Bonjour" : "connected"
            expect(identifier: "lan-peer", labelContaining: text, timeout: 60)
        }
        shot("\(step)-peers")
        closePeers()
        openChat()
    }

    private func expectNode(_ node: String, reachable: Bool) {
        expect(identifier: "node \(node)", labelContaining: reachable ? "· reachable" : "unreachable", timeout: 90)
    }

    private func expect(identifier: String, labelContaining text: String, timeout: TimeInterval) {
        let element = app.descendants(matching: .any)
            .matching(NSPredicate(format: "identifier == %@ AND label CONTAINS %@", identifier, text))
            .firstMatch
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "no \(identifier) with '\(text)'")
    }

    // MARK: - Helpers

    private func launch() {
        app.launch()
        // The local-network permission, should the simulator ask for it.
        let alert = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.firstMatch
        if alert.waitForExistence(timeout: 3) {
            alert.buttons["Allow"].tap()
        }
    }

    private func tapNewChat(_ item: String) {
        let menu = app.buttons["New chat"].firstMatch
        XCTAssertTrue(menu.waitForExistence(timeout: 20))
        menu.tap()
        let button = app.buttons[item].firstMatch
        XCTAssertTrue(button.waitForExistence(timeout: 5))
        button.tap()
    }

    /// A sheet can repeat a label of the screen behind it, which is still in the hierarchy.
    private func tapFrontmost(_ label: String) {
        let matches = app.buttons.matching(identifier: label)
        XCTAssertTrue(matches.firstMatch.waitForExistence(timeout: 10))
        guard let button = matches.allElementsBoundByIndex.last(where: \.isHittable) else {
            return XCTFail("nothing to tap for \(label)")
        }
        button.tap()
    }

    private func openChat() {
        let row = app.staticTexts[chat].firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 20))
        row.tap()
        XCTAssertTrue(app.staticTexts["End-to-end encrypted"].waitForExistence(timeout: 10))
    }

    private func leaveChat() {
        let back = app.navigationBars.buttons.firstMatch
        XCTAssertTrue(back.waitForExistence(timeout: 10))
        back.tap()
        XCTAssertTrue(app.buttons["Settings"].firstMatch.waitForExistence(timeout: 10))
    }

    private func type(_ text: String, into field: XCUIElement) {
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        field.tap()
        field.typeText(text)
    }

    private func send(_ text: String) {
        let field = app.textFields["Message"].exists ? app.textFields["Message"] : app.textViews["Message"]
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        expectEnabled(field)
        field.tap()
        field.typeText(text)
        let button = app.buttons["Send"]
        expectEnabled(button)
        button.tap()
        expectText(text, timeout: 10)
        // An empty field reports its placeholder (or nothing) as its value.
        XCTAssertTrue(["", "Message"].contains(field.value as? String ?? ""), "the draft was not cleared")
    }

    private func expectText(_ text: String, timeout: TimeInterval = 90) {
        XCTAssertTrue(
            app.staticTexts[text].firstMatch.waitForExistence(timeout: timeout), "missing text: \(text)"
        )
    }

    private func expectEnabled(_ element: XCUIElement) {
        let enabled = expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: element)
        wait(for: [enabled], timeout: 15)
    }

    /// Every message of mine is held by at least one peer.
    private func waitForSent() {
        let unsent = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label == 'Sending' OR label == 'Pending' OR identifier == 'pending'"))
            .firstMatch
        XCTAssertTrue(unsent.waitForNonExistence(timeout: 60), "a message is still waiting for a peer")
        XCTAssertFalse(app.buttons["Not sent · Retry"].exists)
        XCTAssertTrue(app.images.matching(NSPredicate(format: "label == 'Sent'")).firstMatch.exists)
    }
}
