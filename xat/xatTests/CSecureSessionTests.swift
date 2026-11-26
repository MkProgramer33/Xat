import XCTest
@testable import xat

@MainActor
final class CSecureSessionTests: XCTestCase {
    private let factory = CSecureSessionFactory()

    private func pair() throws -> (inviter: SecureSession, joiner: SecureSession) {
        let (invite, inviter) = try factory.createInvite()
        return (inviter, try factory.acceptInvite(invite))
    }

    /// What the store does on a successful send, followed by the receiver's poll.
    private func transfer(
        _ text: String, from sender: SecureSession, to receiver: SecureSession,
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        let note = try sender.encrypt(Data(text.utf8))
        XCTAssertEqual(note.address, sender.sendAddress, "encrypt must not move the send address", file: file, line: line)
        XCTAssertEqual(note.address, receiver.recvAddress, file: file, line: line)
        try sender.commitSend(nextAddress: note.nextAddress)
        XCTAssertEqual(sender.sendAddress, note.nextAddress, file: file, line: line)
        let plaintext = try receiver.decrypt(header: note.header, ciphertext: note.ciphertext)
        XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), text, file: file, line: line)
        XCTAssertEqual(receiver.recvAddress, note.nextAddress, file: file, line: line)
    }

    private func assertThrows<T>(
        _ expected: SecureSessionError, _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            XCTAssertEqual(String(describing: error), String(describing: expected), file: file, line: line)
        }
    }

    func testProviderUsesCEngine() {
        XCTAssertTrue(CryptoProvider.factory is CSecureSessionFactory)
    }

    func testRoundTripBothDirections() throws {
        let (inviter, joiner) = try pair()
        XCTAssertFalse(inviter.isInitiator)
        XCTAssertTrue(joiner.isInitiator)
        XCTAssertFalse(inviter.canSend)
        XCTAssertTrue(joiner.canSend)
        assertThrows(.cannotSendYet, try inviter.encrypt(Data("too early".utf8)))

        try transfer("hello", from: joiner, to: inviter)
        XCTAssertTrue(inviter.canSend)
        for round in 1...5 {
            try transfer("inviter \(round) 👋", from: inviter, to: joiner)
            try transfer("inviter again \(round)", from: inviter, to: joiner)
            try transfer("joiner \(round) adéu", from: joiner, to: inviter)
        }
        try transfer("", from: joiner, to: inviter)
        try transfer(String(repeating: "long ", count: 20_000), from: inviter, to: joiner)
    }

    func testSerializeRestoreMidConversation() throws {
        var (inviter, joiner) = try pair()
        try transfer("hello", from: joiner, to: inviter)
        try transfer("one", from: inviter, to: joiner)

        let blob = try inviter.serialize()
        inviter = try factory.restore(blob)
        XCTAssertEqual(try inviter.serialize(), blob)
        XCTAssertTrue(inviter.canSend)
        XCTAssertFalse(inviter.isInitiator)
        joiner = try factory.restore(joiner.serialize())

        try transfer("two", from: joiner, to: inviter)
        try transfer("three", from: inviter, to: joiner)
    }

    /// The store persists the note and the advanced session, and only commits after the POST.
    func testRetryAfterRestoreKeepsAddressChains() throws {
        var (inviter, joiner) = try pair()
        let note = try joiner.encrypt(Data("hello".utf8))
        let oldAddress = joiner.sendAddress

        joiner = try factory.restore(joiner.serialize())   // app killed before the node answered
        XCTAssertEqual(joiner.sendAddress, oldAddress)
        try joiner.commitSend(nextAddress: note.nextAddress)
        joiner = try factory.restore(joiner.serialize())

        _ = try inviter.decrypt(header: note.header, ciphertext: note.ciphertext)
        // The node may hold the note twice; the copy at the old address is never read again.
        XCTAssertNotEqual(inviter.recvAddress, note.address)
        try transfer("next", from: joiner, to: inviter)
        try transfer("reply", from: inviter, to: joiner)
    }

    func testTamperedNoteIsRejectedAndStateUnchanged() throws {
        let (inviter, joiner) = try pair()
        try transfer("hello", from: joiner, to: inviter)
        let note = try inviter.encrypt(Data("genuine".utf8))
        try inviter.commitSend(nextAddress: note.nextAddress)

        let before = try joiner.serialize()
        func flipped(_ data: Data, at offset: Int) -> Data {
            var copy = data
            copy[copy.startIndex + offset] ^= 0x01
            return copy
        }
        let forgeries: [(Data, Data)] = [
            (flipped(note.header, at: 0), note.ciphertext),
            (flipped(note.header, at: note.header.count - 1), note.ciphertext),
            (note.header, flipped(note.ciphertext, at: 0)),
            (note.header, flipped(note.ciphertext, at: note.ciphertext.count - 1)),
            (note.header, note.ciphertext.dropLast()),
            (note.header.dropLast(), note.ciphertext),
            (note.header, Data()),
            (Data(), note.ciphertext),
            (Data(repeating: 0, count: 96), Data(repeating: 0, count: 112)),
        ]
        for (header, ciphertext) in forgeries {
            assertThrows(.authenticationFailed, try joiner.decrypt(header: header, ciphertext: ciphertext))
            XCTAssertEqual(try joiner.serialize(), before)
        }
        // Slices with a non-zero start index must work too.
        let header = (Data([0]) + note.header).dropFirst()
        let ciphertext = (Data([0]) + note.ciphertext).dropFirst()
        XCTAssertEqual(try joiner.decrypt(header: header, ciphertext: ciphertext), Data("genuine".utf8))
        // A replay is rejected as well.
        let after = try joiner.serialize()
        assertThrows(.authenticationFailed, try joiner.decrypt(header: note.header, ciphertext: note.ciphertext))
        XCTAssertEqual(try joiner.serialize(), after)
    }

    func testErrorMapping() throws {
        let (invite, inviter) = try factory.createInvite()
        assertThrows(.invalidInvite, try factory.acceptInvite(Data()))
        assertThrows(.invalidInvite, try factory.acceptInvite(invite.dropLast()))
        assertThrows(.invalidInvite, try factory.acceptInvite(invite + Data([0])))
        var wrongVersion = invite
        wrongVersion[0] = 0x4D
        assertThrows(.invalidInvite, try factory.acceptInvite(wrongVersion))
        var lowOrderKey = invite
        lowOrderKey.replaceSubrange(97..<129, with: Data(count: 32))
        assertThrows(.invalidInvite, try factory.acceptInvite(lowOrderKey))

        assertThrows(.corruptState, try factory.restore(Data()))
        assertThrows(.corruptState, try factory.restore(Data("{}".utf8)))
        var blob = try inviter.serialize()
        blob[40] ^= 0x01
        assertThrows(.corruptState, try factory.restore(blob))

        assertThrows(.corruptState, try inviter.commitSend(nextAddress: Data(count: 31)))
    }

    func testRealInviteSurvivesTextAndQRCode() throws {
        let (invite, _) = try factory.createInvite()
        XCTAssertEqual(invite.count, 129)
        let code = InviteCode.encode(invite)
        XCTAssertEqual(code.count, 172)
        XCTAssertNil(code.rangeOfCharacter(from: CharacterSet(charactersIn: "+/=")))
        XCTAssertEqual(InviteCode.decode(code), invite)
        XCTAssertEqual(InviteCode.decode("  \(code.prefix(50))\n\(code.dropFirst(50)) \n"), invite)

        let image = try XCTUnwrap(QRCodeView.makeImage(code))
        // Same white margin that the view draws around the code.
        let margin: CGFloat = 40
        let size = CGSize(width: image.size.width + 2 * margin, height: image.size.height + 2 * margin)
        let framed = UIGraphicsImageRenderer(size: size).image { context in
            UIColor.white.setFill()
            context.fill(CGRect(origin: .zero, size: size))
            image.draw(at: CGPoint(x: margin, y: margin))
        }
        let detector = try XCTUnwrap(CIDetector(
            ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        ))
        let features = detector.features(in: try XCTUnwrap(CIImage(image: framed)))
        let scanned = try XCTUnwrap((features.first as? CIQRCodeFeature)?.messageString)
        let joiner = try factory.acceptInvite(try XCTUnwrap(InviteCode.decode(scanned)))
        XCTAssertTrue(joiner.isInitiator)
    }
}
