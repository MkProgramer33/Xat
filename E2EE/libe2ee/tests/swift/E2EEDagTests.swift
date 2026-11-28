import XCTest
import E2EECore

/// Smoke test proving the DAG C API (e2ee_dag.h) is visible from Swift via `import E2EECore`.
final class E2EEDagTests: XCTestCase {
    private func string(_ p: UnsafeMutablePointer<CChar>?) -> String {
        defer { e2ee_string_free(p) }
        return p.map { String(cString: $0) } ?? ""
    }

    func testMineInsertAndSync() throws {
        var a: OpaquePointer?
        var b: OpaquePointer?
        XCTAssertEqual(e2ee_dag_create(3, &a), E2EE_OK.rawValue)
        XCTAssertEqual(e2ee_dag_create(3, &b), E2EE_OK.rawValue)
        guard let a, let b else { return XCTFail("no dag") }
        defer { e2ee_dag_free(a); e2ee_dag_free(b) }

        var json: UnsafeMutablePointer<CChar>?
        var hash = [CChar](repeating: 0, count: 65)
        let to = String(repeating: "ab", count: 32)
        XCTAssertEqual(e2ee_dag_add_local(a, "{\"c\":\"hola 👋\"}", to, 1_700_000_000, &json, &hash),
                       E2EE_OK.rawValue)
        let hex = String(cString: hash)
        XCTAssertTrue(hex.hasPrefix("000"))
        let note = string(json)
        XCTAssertTrue(note.contains("\"pubkey\":\"\(to)\""))

        // Gossip: peer B validates and stores the note under the same hash.
        var hashB = [CChar](repeating: 0, count: 65)
        XCTAssertEqual(e2ee_dag_insert_json(b, note, &hashB), E2EE_OK.rawValue)
        XCTAssertEqual(String(cString: hashB), hex)
        XCTAssertEqual(e2ee_dag_has(b, hex), 1)
        XCTAssertEqual(e2ee_dag_count(b), 1)

        // Tampered note is rejected.
        let forged = note.replacingOccurrences(of: "hola", with: "adeu")
        XCTAssertEqual(e2ee_dag_insert_json(b, forged, &hashB), E2EE_ERR_AUTH.rawValue)

        var out: UnsafeMutablePointer<CChar>?
        XCTAssertEqual(e2ee_dag_notes_json(b, to, &out), E2EE_OK.rawValue)
        let listing = try JSONSerialization.jsonObject(with: Data(string(out).utf8)) as? [String: Any]
        XCTAssertNotNil((listing?["notes"] as? [String: Any])?[hex])
    }
}
