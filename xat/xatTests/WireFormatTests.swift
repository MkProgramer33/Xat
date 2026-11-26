import XCTest
@testable import xat

@MainActor
final class WireFormatTests: XCTestCase {
    // Fixture: output of `Middleware._serialize_payload(header, ciphertext)` in
    // E2EE/middleware/middleware.py for these bytes (chosen to produce "+" and "/").
    private let header = Data(Array(repeating: [0xFB, 0xFF, 0xFE, 0x00, 0x3F] as [UInt8], count: 3).flatMap { $0 })
    private let ciphertext = Data((240...255).map { UInt8($0) }) + Data("?>~".utf8)
    private let python = #"{"ciphertext":"8PHy8/T19vf4+fr7/P3+/z8+fg==","header":"+//+AD/7//4AP/v//gA/"}"#

    func testEncodingMatchesPythonMiddleware() throws {
        XCTAssertEqual(try NoteContent(ciphertext: ciphertext, header: header).encodedString(), python)
    }

    func testDecodesPythonMiddlewareOutput() throws {
        XCTAssertEqual(try NoteContent(string: python), NoteContent(ciphertext: ciphertext, header: header))
    }

    func testRealNoteHasPythonShape() throws {
        let factory = CSecureSessionFactory()
        let (invite, inviter) = try factory.createInvite()
        let note = try factory.acceptInvite(invite).encrypt(Data("hello".utf8))
        XCTAssertEqual(note.header.count, 96)
        XCTAssertEqual(note.ciphertext.count, 112)   // Padmé: 64 padded + CBC block + tag

        let text = try NoteContent(ciphertext: note.ciphertext, header: note.header).encodedString()
        XCTAssertEqual(
            text,
            #"{"ciphertext":"\#(note.ciphertext.base64EncodedString())","header":"\#(note.header.base64EncodedString())"}"#
        )
        let content = try NoteContent(string: text)
        XCTAssertEqual(try inviter.decrypt(header: content.header, ciphertext: content.ciphertext), Data("hello".utf8))
    }
}
