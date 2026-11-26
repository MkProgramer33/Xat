import XCTest
import E2EECore

/// Smoke test proving the C API is usable from Swift via `import E2EECore`.
final class E2EECoreTests: XCTestCase {
    private func address(_ s: OpaquePointer, send: Bool) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: Int(E2EE_ADDR_LEN))
        let rc = send ? e2ee_session_send_address(s, &out) : e2ee_session_recv_address(s, &out)
        XCTAssertEqual(rc, E2EE_OK.rawValue)
        return out
    }

    private func send(_ from: OpaquePointer, _ to: OpaquePointer, _ text: String) {
        let pt = Array(text.utf8)
        var hdr: UnsafeMutablePointer<UInt8>?
        var ct: UnsafeMutablePointer<UInt8>?
        var hlen = 0, clen = 0
        var used = [UInt8](repeating: 0, count: 32), next = [UInt8](repeating: 0, count: 32)
        XCTAssertEqual(e2ee_encrypt(from, pt, pt.count, &hdr, &hlen, &ct, &clen, &used, &next),
                       E2EE_OK.rawValue)
        XCTAssertEqual(used, address(to, send: false))
        XCTAssertEqual(e2ee_commit_send(from, next), E2EE_OK.rawValue)

        var out: UnsafeMutablePointer<UInt8>?
        var olen = 0
        XCTAssertEqual(e2ee_decrypt(to, hdr, hlen, ct, clen, &out, &olen), E2EE_OK.rawValue)
        XCTAssertEqual(String(decoding: UnsafeBufferPointer(start: out, count: olen), as: UTF8.self), text)
        XCTAssertEqual(address(to, send: false), next)
        e2ee_buffer_free(hdr, hlen)
        e2ee_buffer_free(ct, clen)
        e2ee_buffer_free(out, olen)
    }

    func testInviteRoundTrip() {
        var invite = [UInt8](repeating: 0, count: Int(E2EE_INVITE_LEN))
        var bob: OpaquePointer?
        var alice: OpaquePointer?
        XCTAssertEqual(e2ee_invite_create(&invite, &bob), E2EE_OK.rawValue)
        XCTAssertEqual(e2ee_invite_accept(invite, invite.count, &alice), E2EE_OK.rawValue)
        guard let bob, let alice else { return XCTFail("no session") }
        defer { e2ee_session_free(bob); e2ee_session_free(alice) }

        XCTAssertEqual(e2ee_session_is_initiator(alice), 1)
        XCTAssertEqual(e2ee_session_can_send(bob), 0)
        send(alice, bob, "hello")
        XCTAssertEqual(e2ee_session_can_send(bob), 1)
        send(bob, alice, "hola 👋")
        send(alice, bob, "adéu")
        XCTAssertEqual(String(cString: e2ee_strerror(E2EE_ERR_AUTH.rawValue)),
                       "authentication failed (header or message)")
    }
}
