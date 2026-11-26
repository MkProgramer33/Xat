import XCTest

/// Two-simulator end-to-end test against a real node. Each method is one side of one
/// phase; `xat/scripts/e2e.sh` runs them in the right order, two at a time.
/// They are skipped unless that script sets `E2E_DIR`.
@MainActor
final class EndToEndTests: XCTestCase {
    private var app: XCUIApplication!
    private let environment = ProcessInfo.processInfo.environment

    private let established = "Secure session established"
    private let fromInviter = [
        "A1 hola Bruno secret", "A2 how are you secret", "A3 see you soon secret", "A4 after relaunch secret",
    ]
    private let fromJoiner = [
        "B1 hi Alice secret", "B2 fine thanks secret", "B3 bye for now secret", "B4 welcome back secret",
    ]
    private let offline = "A5 sent while offline secret"
    private let finalReply = "B5 got it after retry secret"

    override func setUp() async throws {
        try XCTSkipUnless(environment["E2E_DIR"] != nil, "Run through xat/scripts/e2e.sh")
        continueAfterFailure = false
        app = XCUIApplication()
    }

    // MARK: - Phase 1: pairing

    func testInviterCreatesInvite() throws {
        app.launch()
        tapNewChat("Create invite")
        type("Bruno", into: app.textFields["Contact nickname"])
        tapFrontmost("Create invite")
        let copy = app.buttons["Copy"]
        XCTAssertTrue(copy.waitForExistence(timeout: 10))
        attachScreenshot("invite")
        copy.tap()
        XCTAssertTrue(app.buttons["Copied"].waitForExistence(timeout: 5))
        app.buttons["Open chat"].tap()
        expectText("Waiting for your contact to join…")
    }

    // MARK: - Phase 2: conversation (both methods run at the same time)

    func testInviterConversation() throws {
        app.launch()
        openChat("Bruno")
        expectText(established, timeout: 240)
        for index in 0..<3 {
            send(fromInviter[index])
            expectText(fromJoiner[index])
        }

        app.terminate()
        app.launch()
        openChat("Bruno")
        for text in [fromInviter[2], fromJoiner[2]] { expectText(text) }
        send(fromInviter[3])
        expectText(fromJoiner[3])
        waitForSent()
        holdForScreenshot("inviter", chat: "Bruno", showing: fromJoiner[3])
    }

    func testJoinerJoinsAndConverses() throws {
        app.launch()
        if let url = environment["E2E_NODE_URL"] { setNodeURL(url) }
        tapNewChat("Join with invite")
        type("Alice", into: app.textFields["Contact nickname"])
        let paste = app.buttons["Paste"].firstMatch
        XCTAssertTrue(paste.waitForExistence(timeout: 5))
        paste.tap()
        let join = app.buttons["Join"]
        expectEnabled(join)
        join.tap()
        expectText(established, timeout: 60)
        for index in 0..<4 {
            expectText(fromInviter[index], timeout: 240)
            send(fromJoiner[index])
        }
        waitForSent()
        holdForScreenshot("joiner", chat: "Alice", showing: fromJoiner[3])
    }

    // MARK: - Phase 3: node down, relaunch, retry

    func testInviterSendsWhileNodeIsDown() throws {
        app.launch()
        openChat("Bruno")
        send(offline)
        let retry = app.buttons["Not sent · Retry"]
        XCTAssertTrue(retry.waitForExistence(timeout: 30))
        app.terminate()
        app.launch()
        openChat("Bruno")
        expectText(offline)
        XCTAssertTrue(retry.waitForExistence(timeout: 10), "the failed state survives a relaunch")
        holdForScreenshot("offline", chat: "Bruno", showing: offline)
    }

    func testInviterRetries() throws {
        app.launch()
        openChat("Bruno")
        let retry = app.buttons["Not sent · Retry"]
        XCTAssertTrue(retry.waitForExistence(timeout: 10))
        retry.tap()
        XCTAssertTrue(retry.waitForNonExistence(timeout: 30))
        waitForSent()
    }

    func testJoinerReceivesRetried() throws {
        app.launch()
        openChat("Alice")
        expectText(offline, timeout: 60)
        send(finalReply)
        waitForSent()
        holdForScreenshot("joiner-retry", chat: "Alice", showing: finalReply)
    }

    func testInviterReceivesFinalReply() throws {
        app.launch()
        openChat("Bruno")
        expectText(finalReply, timeout: 60)
        holdForScreenshot("inviter-retry", chat: "Bruno", showing: finalReply)
    }

    // MARK: - Helpers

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

    private func setNodeURL(_ url: String) {
        let settings = app.buttons["Settings"].firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 20))
        settings.tap()
        let field = app.textFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        // Put the cursor at the end, then replace the whole value.
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5)).tap()
        let old = field.value as? String ?? ""
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: old.count) + url)
        XCTAssertEqual(field.value as? String, url)
        app.buttons["Save"].tap()
    }

    private func openChat(_ name: String) {
        let row = app.staticTexts[name].firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 20))
        row.tap()
        XCTAssertTrue(app.staticTexts["End-to-end encrypted"].waitForExistence(timeout: 10))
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

    /// No message of mine is pending or failed.
    private func waitForSent() {
        let pending = app.images.matching(NSPredicate(format: "label == 'Sending'")).firstMatch
        XCTAssertTrue(pending.waitForNonExistence(timeout: 30))
        XCTAssertFalse(app.buttons["Not sent · Retry"].exists)
    }

    private func attachScreenshot(_ name: String) {
        let attachment = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    /// Reopens the chat (no keyboard, and what is shown comes from disk), tells the
    /// script the screen is ready, and keeps it up until the script has captured it
    /// with `simctl io screenshot`.
    private func holdForScreenshot(_ name: String, chat: String, showing last: String) {
        guard let directory = environment["E2E_DIR"] else { return }
        app.terminate()
        app.launch()
        openChat(chat)
        expectText(last, timeout: 10)
        Thread.sleep(forTimeInterval: 1.5)   // let the transition finish
        let base = URL(filePath: directory)
        FileManager.default.createFile(atPath: base.appending(path: "\(name).ready").path, contents: nil)
        let done = base.appending(path: "\(name).done").path
        let deadline = Date().addingTimeInterval(60)
        while !FileManager.default.fileExists(atPath: done), Date() < deadline {
            Thread.sleep(forTimeInterval: 0.5)
        }
    }
}
