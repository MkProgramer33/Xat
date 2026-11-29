import Network
import Security
import os
import XCTest
@testable import xat

/// Throwaway keys made with openssl for these tests only. The expected pins were computed with:
///
///     openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der \\
///       | openssl dgst -sha256 -binary | base64
private enum TestKey {
    /// EC P-256 key A.
    static let pinA = "vB3hxdRPbr2P5L9Hu3m37j7knmEIkpWyUpV81gv/iDg="
    /// EC P-256 key B.
    static let pinB = "N9ORnGZXGKSQwk/hLOVuwSV+/tqfwEF277GOWe4rMao="
    /// RSA 2048.
    static let pinRSA = "vVCRsTRJafCkDsFvcsefoTiOnZcK9KjQjEIHWnYPcFg="

    /// Certificate of key A.
    static let certA = decode("""
        MIIBUjCB+qADAgECAgkAv6bPZzF4CB0wCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKeGF0LXRlc3QtYTAeFw0yNjExMjkxODA1MjZa
        Fw0zNjExMjYxODA1MjZaMBUxEzARBgNVBAMMCnhhdC10ZXN0LWEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQVoZfGqDMQrbrF
        hSfla1sU0wKdGahav+aQJkKeknLczE/AlwSzCVU5v+n18vWzj3HAtYz0NE0vio7P9608dp/UozMwMTAaBgNVHREEEzARgglsb2Nh
        bGhvc3SHBH8AAAEwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDRwAwRAIhAPIK8QGtV9mwTy1r5KUgHVhfKTqqd3jU
        tSiBO3c8NoRnAh815xaQ+zb5wnHoI+1LFzcsgBeN1CquDHkjPIP+n9hv
        """)

    /// Another certificate (new name, serial and dates) of key A.
    static let certARenewed = decode("""
        MIIBSDCB76ADAgECAgkAs8ycIRy9ktQwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSeGF0LXRlc3QtYS1yZW5ld2VkMB4XDTI2MTEy
        OTE4MDUyNloXDTI2MTIyOTE4MDUyNlowHTEbMBkGA1UEAwwSeGF0LXRlc3QtYS1yZW5ld2VkMFkwEwYHKoZIzj0CAQYIKoZIzj0D
        AQcDQgAEFaGXxqgzEK26xYUn5WtbFNMCnRmoWr/mkCZCnpJy3MxPwJcEswlVOb/p9fL1s49xwLWM9DRNL4qOz/etPHaf1KMYMBYw
        FAYDVR0RBA0wC4IJbG9jYWxob3N0MAoGCCqGSM49BAMCA0gAMEUCIQD+pp/3N6PNdwiZ6p5H0jYKHz5tk+oJW9sUFkjmxtofpAIg
        JSGvGdZA1uKzzovZ8TWef7pbxkLmKvb4VQsPIS94/Gs=
        """)

    /// Certificate of key B.
    static let certB = decode("""
        MIIBUzCB+qADAgECAgkA3528vjLGaCwwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKeGF0LXRlc3QtYjAeFw0yNjExMjkxODA1MjZa
        Fw0zNjExMjYxODA1MjZaMBUxEzARBgNVBAMMCnhhdC10ZXN0LWIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATA77CtGv9dSZqW
        CmnYlge2vpAvegb4UNMOtTk30cIimE8MrYlYADUxYN/XVFqExlCVc/oP5+Pn5L6qXrS/38KtozMwMTAaBgNVHREEEzARgglsb2Nh
        bGhvc3SHBH8AAAEwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSAAwRQIgNUnW9kdnZDckkcI+iWjBtzxWYQhUimez
        TaeMtmqHrb8CIQCbyVPX9T5z7MXhkvsICGnVGKvpJiasCeCeE8y0EDGGXQ==
        """)

    /// Certificate of the RSA key.
    static let certRSA = decode("""
        MIICqjCCAZICCQD61xq2CK5SoDANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAx4YXQtdGVzdC1yc2EwHhcNMjYxMTI5MTgwNTI2
        WhcNMzYxMTI2MTgwNTI2WjAXMRUwEwYDVQQDDAx4YXQtdGVzdC1yc2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCu
        7Ihufc3uGj7URGZdwxYzUTq+EaBPiM8ZPKz6hUHEt9mEMl872R2r/ffi59hVCwKKe7+YkBpd20hcAMHOlwM7w/iRa+2quMScWVyr
        pEZQlZlPacVAze1jUqUYy1nZQV5znm16a7pAxGabBJJpyWkZbrCD0c+EBrQ166OOorndBUgUGFgFd0v7EdLZgarL3nC9tGTfauSq
        pUIMiGlZxB07EWfvnDHs5Fsz59uvCP/O1hxhsOHqFjBWIkbF+8PA27EkFxWS20y7SUX8PpKiQNkyiDRrlu1VPn49dXTVH9QfPg0O
        FuUXMN+l5QnilVI4FmzzZkXL9+nbf7++3KcHTsc9AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAAEqKxrzOs5ReJio6nBhsl5vRXBH
        WDMGKVmorTJ2Mlaw7opzY/u49wn7FZlfpwUYFfrYfHYrYWCBgKU4q2B8PM6dzDhyEPKBiqD1mSmuvHDzKIhBMH+4q2uCHBTT0bX2
        w59IvVFzW8kW6mTjfLW0/fE/fXt3fi4BtPOY5txFR7z1WntcjBjGG3H1xRPAA4Xvemi2O58C+IbKs0eCyND/6c1afDznDDhoXLoW
        m2b1Msy6lwojcWZA04cKxZaQoIPCS+RADP8evmvzU3r0Gi6RuUSn14khuZRoTjONpy6QNR/qn7zOiXKHI90m9/vf8QN5oQwGpNpg
        blDTf8wlSRMNnVc=
        """)

    /// PKCS#12 (passphrase "test") of certA and its private key.
    static let identityA = decode("""
        MIIDUgIBAzCCAxgGCSqGSIb3DQEHAaCCAwkEggMFMIIDATCCAfcGCSqGSIb3DQEHBqCCAegwggHkAgEAMIIB3QYJKoZIhvcNAQcB
        MBwGCiqGSIb3DQEMAQMwDgQIg04/C3vQZU0CAggAgIIBsEFugIJeEuwwgvgjdWvihL3uMt3TNp8AesncZ9XLrYbkVADypg3GHyfh
        Z1b0fCZAE1dBQ4Ff1TRgdC80ZAjUX/1qCjK6tJ/CgV6x1lgefw9OmSDNPZyTJCXh3Vkj53Bek9ForNSJ6jWJrDMZMWPsyxdLOjZY
        6fVpHZr8njwGrqjlO5BbrCfgttJXXD+tSyr3Ix61XI5MQ44epU7+N+w2SkyBIv/tlOiUVNiMIWX6C4BUhW/4Z3ON+LcoHGThzgEP
        tcguvOTopXKmipr+nNx/59R66g1E8yymzP2BTetoqUDQGGOzbb+w+0XvbxmUIfoSpEU47QnK1JkDOBSzUD74P0asL5UMy2gujHfZ
        G+uhxt269w4cCV35WZpL3rnFaSELrhTo7+j6uzVZ2/FtAmzxIr6/wSm/2D56X04HQQZvAvpEQPA+aqR86KEf61HfuNcwCbwYtud7
        Kcw6T1P8+PwVhuc4Umtkkn0pqfEUpFmAebDXkzgzdi7g/2oOeQvN7qxh9W1T+fL/DHj2OpPZYP49DbQ+1MXFnVabO281IJrzPjpd
        qenBrUIXX8QRdhISXnkyxDCCAQIGCSqGSIb3DQEHAaCB9ASB8TCB7jCB6wYLKoZIhvcNAQwKAQKggbQwgbEwHAYKKoZIhvcNAQwB
        AzAOBAhpb4fDt20iZAICCAAEgZA91xb5igtjStyyqPrTIeGoI2m1Kh+WndTpXyu0J0/OnwpBCkCdMY1+DhKDgQZMONCVskDIUgUl
        tIhO3O2Zn/Ys79XrZpcT0SOd0ozFKnspW7MKGD+yrKrAu7gJ6mUqv282Lt8n9O2c5XkLgcrkf6+imgnrLW1s0a5XaLGcFAVZb2uc
        mLpo+EQK2g566kfvhVMxJTAjBgkqhkiG9w0BCRUxFgQUv6Al64MS5hizoWQd4XrJSqZhpl0wMTAhMAkGBSsOAwIaBQAEFJ5cQzvZ
        v+v1SVdM7Y6jGnJlbRoCBAiO4l1wkc0nHQICCAA=
        """)

    /// PKCS#12 (passphrase "test") of certARenewed and its private key.
    static let identityARenewed = decode("""
        MIIDSgIBAzCCAxAGCSqGSIb3DQEHAaCCAwEEggL9MIIC+TCCAe8GCSqGSIb3DQEHBqCCAeAwggHcAgEAMIIB1QYJKoZIhvcNAQcB
        MBwGCiqGSIb3DQEMAQMwDgQIYh3M5HNXDgECAggAgIIBqPNPGtU5L9QUglNscUA0Rre02S2r22pnle/aAGY3EbEKnCZGigheyoec
        5kWbrWsKLmBNRa81chhro/r2T4HoZrFVuqNE4kMaTDbjUadkAWbMixj1+kYWsdRE22qx53QXaOyG7WaQEI0HSf+njoBkh3zvxBGe
        UK1vJXoA5NMuh7ApF5+JwxCRlC9PLKZnSRShnWfWSqIwiGR4Npju3Klrcpsl3D7F9Q06Lh6FFz44+fM9573tRgLYwtigYlI2Mfhx
        EiWoqPoER2RwDHWUI+GkJmuBcxYVkcBobx/MyNfzP/0KftHcyrkQA9GNP7tMdb3oFR0BCl8rWwFkVsCziaA9hEhra9qVYIlSXivh
        tv0eRAb6BBgftHBnY3BOKOJD0V14HL3YQE/JyG/1UBjxfcfxrnTBfN6+VBJsnmidnKskzd7wGcz5PvHNur8nZpJXxiuCWrJGj/6C
        0wy7Aj0UxG96Dc8rdIShrye4q8aaRPKYWcuGIwYP7fkyi5jK4xVwAMgaxPue5gD2yvg7rvac2a8gKBj+F+G/mPt4cySGjZx9fWsd
        FGdzIORi7OUwggECBgkqhkiG9w0BBwGggfQEgfEwge4wgesGCyqGSIb3DQEMCgECoIG0MIGxMBwGCiqGSIb3DQEMAQMwDgQIHD1M
        F/y9z10CAggABIGQenb5ZkPIQkSEs5JTKonJT5d76lc9te7XgCcEwYDUWw6uphF27eSzE1XiunmP+YHWkD8iUytLDmYg6CzNw1O6
        RY/30zgUy2SGzzGJ/lZl6zjvasxIldV6+1Z7DmPe6hV5e8GmI5SpMbjvc0qTQdf9jMBpLBSTAHnda8pcr4lJUbTMkm1fryj57EIV
        lsyfL8NkMSUwIwYJKoZIhvcNAQkVMRYEFDCGtfmK1/dztw5er2rim32iBx2nMDEwITAJBgUrDgMCGgUABBSoGL6dTFPAD3ssH11t
        1PxrwIiBawQIxL8d9HsgQ3ECAggA
        """)

    /// PKCS#12 (passphrase "test") of certB and its private key.
    static let identityB = decode("""
        MIIDUgIBAzCCAxgGCSqGSIb3DQEHAaCCAwkEggMFMIIDATCCAfcGCSqGSIb3DQEHBqCCAegwggHkAgEAMIIB3QYJKoZIhvcNAQcB
        MBwGCiqGSIb3DQEMAQMwDgQI3aYHbj4mjBMCAggAgIIBsO5rSo4YoifVZS+ch6Y4DPVh2CQRLynu9/q7y/S9H7naXX9RAz9lbQcK
        UEoh+sIPyGeSevbSiuSWTw3XtmwMVFhIlz70H9vXbfWFz59H0TlViGogL+VZE+wTNOpA69zhBDGAurPiZmBlUPw/bnqPHl3b14T4
        C9TqiWvuQ8HNwjPnPTQnKi1ueVAwWj7uO+08Qsgu1GbqAM0anpeepIE38BO9HxfX3AQohsYe8KZsIu2wBkwIqaH5NZFC0mGUquP7
        xLvnEy42dE/qV4vbZ2UhVASFUKxAdpWlpiCtndghhTsGWs2TMcconDcyqbGBJ0GrI5PuW73ogMWgfwINHgLJdvA6TahAGwTeURS6
        /NOVkeEeN0+cFuXqs52yZGmfQKiajfZz3y3T2Q6KHKNBw1v/Ygsj5rsgv5Yn9Ro7NJjgcjGQwGY0U52eNYuzkklFE3jwVwAlGVP1
        jnqcu7v+6Jhn080dwGjy8C1YN92kc7ZmYiZtblNeUUbsgTyoe1tmT5SEdbUMlbMAimuYQLDbDnhUrfTFfAzbLvWbAY0sT+CCHXlN
        O4y0dK+REg0wlkRx/MSZCDCCAQIGCSqGSIb3DQEHAaCB9ASB8TCB7jCB6wYLKoZIhvcNAQwKAQKggbQwgbEwHAYKKoZIhvcNAQwB
        AzAOBAgV7QmRE2FGFAICCAAEgZAvZV4WfD5dN++swK9Lq/peLMDua4QsfHS8tF+x3D+0TtO/4LYBioyoxwJ1JM9uxzOrrCQMBCAk
        uvDgLrIjuXmDo7bFq3f8broJtxooGf7yp8tXwkL8W+F25MPPNxMPZa9O9t0WE24Jtswogx1/S/+x7Ucp9u90jZFa3QsMcyqJm6jf
        bIRR9Dv8gfJHA4RUS8IxJTAjBgkqhkiG9w0BCRUxFgQU+/+45+GmzyVv6O0UOT+YaGLBjc0wMTAhMAkGBSsOAwIaBQAEFFGKaRxG
        wl0p1SoU3f5hKwi9bYfrBAiYJ9th7KiH6wICCAA=
        """)

    private static func decode(_ base64: String) -> Data {
        Data(base64Encoded: base64, options: .ignoreUnknownCharacters)!
    }
}

// MARK: - Pins and the trust decision

@MainActor
final class NodePinningTests: XCTestCase {
    private func certificate(_ der: Data) throws -> SecCertificate {
        try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
    }

    private func trust(_ der: Data) throws -> SecTrust {
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(
            try certificate(der), SecPolicyCreateBasicX509(), &trust
        )
        XCTAssertEqual(status, errSecSuccess)
        return try XCTUnwrap(trust)
    }

    func testSPKIHashEqualsOpenSSL() throws {
        XCTAssertEqual(NodePinning.pin(of: try certificate(TestKey.certA)), TestKey.pinA)
        XCTAssertEqual(NodePinning.pin(of: try certificate(TestKey.certB)), TestKey.pinB)
        XCTAssertEqual(NodePinning.pin(of: try certificate(TestKey.certRSA)), TestKey.pinRSA)
        XCTAssertEqual(NodePinning.leafPin(of: try trust(TestKey.certA)), TestKey.pinA)
    }

    /// A renewed certificate keeps the pin; another key does not.
    func testRenewalWithTheSameKeyPassesAndAnotherKeyFails() throws {
        XCTAssertNotEqual(TestKey.certA, TestKey.certARenewed)
        let delegate = NodeTrustDelegate(host: "localhost", pin: TestKey.pinA)
        XCTAssertTrue(delegate.evaluate(presented: NodePinning.leafPin(of: try trust(TestKey.certA))))
        XCTAssertTrue(delegate.evaluate(presented: NodePinning.leafPin(of: try trust(TestKey.certARenewed))))
        XCTAssertNil(delegate.takeRejection())

        XCTAssertFalse(delegate.evaluate(presented: NodePinning.leafPin(of: try trust(TestKey.certB))))
        XCTAssertEqual(delegate.takeRejection(), .init(presented: TestKey.pinB))
        XCTAssertNil(delegate.takeRejection(), "reported once")
        XCTAssertFalse(delegate.evaluate(presented: nil), "a key that can't be hashed matches no pin")
        XCTAssertEqual(delegate.takeRejection(), .init(presented: nil))
    }

    /// Without a pin, the session is held to the first key it sees.
    func testFirstContactLocksTheSessionToOneKey() {
        let delegate = NodeTrustDelegate(host: "localhost", pin: nil)
        XCTAssertNil(delegate.acceptedPin)
        XCTAssertFalse(delegate.evaluate(presented: nil))
        XCTAssertTrue(delegate.evaluate(presented: TestKey.pinA))
        XCTAssertEqual(delegate.acceptedPin, TestKey.pinA)
        XCTAssertFalse(delegate.evaluate(presented: TestKey.pinB))
        XCTAssertEqual(delegate.acceptedPin, TestKey.pinA)
    }

    func testMatchingAndNormalizing() {
        XCTAssertTrue(NodePinning.matches(TestKey.pinA, TestKey.pinA))
        XCTAssertFalse(NodePinning.matches(TestKey.pinA, TestKey.pinB))
        XCTAssertFalse(NodePinning.matches("", ""), "not pins")
        XCTAssertFalse(NodePinning.matches("AAAA", "AAAA"))
        XCTAssertEqual(NodePinning.normalize(" sha256/\(TestKey.pinA)\n"), TestKey.pinA)
        for bad in ["", "abc", String(TestKey.pinA.dropLast()), TestKey.pinA + "A",
                    String(repeating: "!", count: 44), String(repeating: "A", count: 44)] {
            XCTAssertNil(NodePinning.normalize(bad), bad)
        }
    }
}

// MARK: - Stored pins

@MainActor
final class NodePinStoreTests: XCTestCase {
    private let seed = NodeAddress.parse("https://localhost:18000")!
    private let other = "https://localhost:18001"
    private let now = Date(timeIntervalSince1970: 1_000)

    private func directory() -> NodeDirectory {
        var directory = NodeDirectory(seeds: [seed])
        directory.learn(["localhost:18001"], from: seed)
        return directory
    }

    func testTrustOnFirstUseStoresThePinAndNeverReplacesIt() {
        var directory = directory()
        XCTAssertEqual(directory.records[other]?.pinStatus, .pending)
        XCTAssertTrue(directory.trustOnFirstUse(TestKey.pinA, for: other, at: now))
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)
        XCTAssertEqual(directory.records[other]?.pinSource, .firstContact)
        XCTAssertEqual(directory.records[other]?.pinStatus, .pinned)
        XCTAssertFalse(directory.trustOnFirstUse(TestKey.pinB, for: other, at: now))
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)
    }

    func testLearnedPinIsPendingUntilVerifiedAndConflictsAreIgnored() {
        var directory = directory()
        XCTAssertNil(directory.learnPin("junk", for: "localhost:18001", from: seed))
        XCTAssertNil(directory.learnPin(TestKey.pinA, for: "localhost:9", from: seed), "unknown node")
        XCTAssertEqual(directory.learnPin(TestKey.pinA, for: "localhost:18001", from: seed), other)
        XCTAssertEqual(directory.records[other]?.pinSource, .learned)
        XCTAssertEqual(directory.records[other]?.pinStatus, .pending)

        XCTAssertNil(directory.learnPin(TestKey.pinB, for: "localhost:18001", from: seed))
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA, "the first pin stays")
        directory.confirmPin(other, at: now)
        XCTAssertEqual(directory.records[other]?.pinStatus, .pinned)
        XCTAssertNil(directory.learnPin(TestKey.pinB, for: "localhost:18001", from: seed))
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)

        // Nor does a learned pin replace one from a first contact.
        XCTAssertTrue(directory.trustOnFirstUse(TestKey.pinA, for: seed.absoluteString, at: now))
        XCTAssertNil(directory.learnPin(TestKey.pinB, for: "localhost:18000", from: seed))
        XCTAssertEqual(directory.records[seed.absoluteString]?.pin, TestKey.pinA)
    }

    /// Seeds are the user's choice: no peer gets to say which key they have.
    func testPeersCannotPinASeed() {
        var directory = directory()
        XCTAssertNil(directory.learnPin(TestKey.pinB, for: "localhost:18000", from: seed))
        XCTAssertNil(directory.records[seed.absoluteString]?.pin)
    }

    func testRemoteSourcesCannotPinLoopbackNodes() {
        var directory = directory()
        let remote = NodeAddress.parse("https://seed.example.org:8000")!
        XCTAssertNil(directory.learnPin(TestKey.pinA, for: "localhost:18001", from: remote))
        XCTAssertNil(directory.records[other]?.pin)
    }

    func testUserPinReplacesOnlyAnUnverifiedPin() throws {
        var directory = directory()
        _ = directory.learnPin(TestKey.pinB, for: "localhost:18001", from: seed)
        XCTAssertTrue(try directory.setUserPin(TestKey.pinA, for: other))
        XCTAssertEqual(directory.records[other]?.pinSource, .user)
        XCTAssertEqual(directory.records[other]?.pinStatus, .pending)
        directory.confirmPin(other, at: now)
        XCTAssertFalse(try directory.setUserPin(TestKey.pinA, for: other), "unchanged")
        XCTAssertThrowsError(try directory.setUserPin(TestKey.pinB, for: other))
        XCTAssertThrowsError(try directory.setUserPin("nonsense", for: other))
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)
    }

    func testMismatchKeepsThePinUntilTheNodeIsRemoved() throws {
        var directory = directory()
        _ = directory.trustOnFirstUse(TestKey.pinA, for: other, at: now)
        directory.succeeded(other, at: now, registered: true)
        directory.pinMismatch(other, presented: TestKey.pinB, at: now)
        XCTAssertEqual(directory.records[other]?.pinStatus, .mismatch)
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)
        XCTAssertEqual(directory.records[other]?.rejectedPin, TestKey.pinB)
        XCTAssertEqual(directory.records[other]?.isReachable, false)

        // It survives a relaunch.
        let saved = try JSONDecoder().decode([NodeRecord].self, from: JSONEncoder().encode(directory.sorted))
        var restored = NodeDirectory(seeds: [seed], history: saved)
        XCTAssertEqual(restored.records[other]?.pinStatus, .mismatch)
        XCTAssertEqual(restored.records[other]?.pin, TestKey.pinA)
        XCTAssertEqual(restored.records[other]?.isReachable, false)

        restored.forget(other)
        restored.learn(["localhost:18001"], from: seed)
        XCTAssertNil(restored.records[other]?.pin)
        XCTAssertEqual(restored.records[other]?.pinStatus, .pending)
    }

    func testRecordsSavedBeforePinningStillLoad() throws {
        let old = Data(#"[{"url":"https://localhost:18001","isSeed":false,"failures":0,"nextAttempt":0}]"#.utf8)
        let records = try JSONDecoder().decode([NodeRecord].self, from: old)
        XCTAssertNil(records.first?.pin)
        XCTAssertEqual(records.first?.pinStatus, .pending)
    }

    func testFloodingAddressesDoesNotEvictAPinnedNode() {
        var directory = directory()
        _ = directory.trustOnFirstUse(TestKey.pinA, for: other, at: now)
        directory.pinMismatch(other, presented: TestKey.pinB, at: now)
        for index in 0..<(NodeDirectory.maxLearned * 2) {
            directory.learn(["n\(index).example:1"], from: seed)
            directory.succeeded("https://n\(index).example:1", at: now, registered: false)
        }
        XCTAssertEqual(directory.records[other]?.pin, TestKey.pinA)
    }

    func testPeerListsCarryPins() throws {
        let json = Data("""
            {"self":"a:1","peers":[
              {"addr":"a:2","kind":"node","node_id":"n","pin_sha256":"\(TestKey.pinA)"},
              {"addr":"a:3","kind":"node","node_id":"m","pin_sha256":null},
              {"addr":"none","kind":"phone","node_id":"p"}]}
            """.utf8)
        let list = try JSONDecoder().decode(PeerList.self, from: json)
        XCTAssertEqual(list.peers.map(\.pin_sha256), [TestKey.pinA, nil, nil])
    }
}

// MARK: - PeerManager

/// A node with a TLS key, as the app sees it through a pinning transport.
private actor KeyedNode {
    private(set) var key: String
    private(set) var peers: [PeerInfo] = []
    /// The pin each answered request was made under.
    private(set) var servedUnder: [String?] = []
    private(set) var firstContacts = 0

    init(key: String) { self.key = key }

    func setKey(_ key: String) { self.key = key }
    func setPeers(_ peers: [PeerInfo]) { self.peers = peers }

    func firstContact(_ pin: String?) throws -> String {
        try check(pin)
        firstContacts += 1
        return key
    }

    /// The TLS handshake: refused before the request if the pin is for another key.
    private func check(_ pin: String?) throws {
        if let pin, pin != key { throw NodeError.pinMismatch(presented: key) }
    }

    func serve(_ pin: String?) throws -> [PeerInfo] {
        try check(pin)
        servedUnder.append(pin)
        return peers
    }
}

private struct KeyedTransport: NodeTransport {
    let node: KeyedNode
    let pin: String?

    func firstContactPin() async throws -> String? { try await node.firstContact(pin) }
    func register(_ registration: Registration) async throws -> PeerList {
        PeerList(peers: try await node.serve(pin))
    }
    func inventory() async throws -> [String] {
        _ = try await node.serve(pin)
        return []
    }
    func notes(withHashes hashes: [String]) async throws -> Data { Data(#"{"notes":{}}"#.utf8) }
    func putNotes(_ notes: [DagNote]) async throws -> PutResult {
        _ = try await node.serve(pin)
        return PutResult(accepted: [])
    }
}

@MainActor
final class PeerManagerPinningTests: XCTestCase {
    private func makeDefaults() throws -> UserDefaults {
        let suite = "xatTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults.standard.removePersistentDomain(forName: suite) }
        return try XCTUnwrap(UserDefaults(suiteName: suite))
    }

    private func manager(_ defaults: UserDefaults, _ nodes: [Int: KeyedNode]) -> PeerManager {
        PeerManager(
            dag: quickBoard(), defaults: defaults, enableLAN: false,
            makePinnedTransport: { url, pin in KeyedTransport(node: nodes[url.port!]!, pin: pin) }
        )
    }

    private let seedID = "https://localhost:18000"
    private let otherID = "https://localhost:18001"

    func testPinsOnFirstContactAndPersists() async throws {
        let node = KeyedNode(key: TestKey.pinA)
        let defaults = try makeDefaults()
        let peers = manager(defaults, [18000: node])
        peers.start()
        try await eventually("the node") { peers.reachableNodes == 1 }
        peers.stop()
        XCTAssertEqual(peers.seeds.first?.pin, TestKey.pinA)
        XCTAssertEqual(peers.seeds.first?.pinSource, .firstContact)
        XCTAssertEqual(peers.seeds.first?.pinStatus, .pinned)
        let served = await node.servedUnder
        XCTAssertFalse(served.isEmpty)
        XCTAssertTrue(served.allSatisfy { $0 == TestKey.pinA }, "nothing but /identity before pinning")

        let relaunched = manager(defaults, [18000: node])
        XCTAssertEqual(relaunched.seeds.first?.pin, TestKey.pinA)
        XCTAssertEqual(relaunched.seeds.first?.pinStatus, .pinned)
    }

    func testAChangedKeyIsRefusedWhileTheOtherNodeKeepsWorking() async throws {
        let seed = KeyedNode(key: TestKey.pinA)
        let other = KeyedNode(key: TestKey.pinB)
        await seed.setPeers([PeerInfo(addr: "localhost:18001", kind: "node", node_id: "n", pin_sha256: TestKey.pinB)])
        let defaults = try makeDefaults()
        let peers = manager(defaults, [18000: seed, 18001: other])
        peers.start()
        try await eventually("both nodes") { peers.reachableNodes == 2 }
        XCTAssertEqual(peers.directory.records[otherID]?.pinSource, .learned)
        XCTAssertEqual(peers.directory.records[otherID]?.pinStatus, .pinned)
        let contacts = await other.firstContacts
        XCTAssertEqual(contacts, 0, "a learned pin is enforced, not replaced by a first contact")

        await other.setKey(TestKey.pinRSA)
        let before = await other.servedUnder.count
        try await eventually("the mismatch") { peers.directory.records[self.otherID]?.pinStatus == .mismatch }
        XCTAssertEqual(peers.directory.records[otherID]?.pin, TestKey.pinB)
        XCTAssertEqual(peers.directory.records[otherID]?.rejectedPin, TestKey.pinRSA)
        XCTAssertEqual(peers.mismatchedNodes.map(\.id), [otherID])
        XCTAssertEqual(peers.reachableNodes, 1)
        XCTAssertEqual(peers.directory.records[seedID]?.isReachable, true)
        peers.stop()
        let after = await other.servedUnder.count
        XCTAssertEqual(after, before, "nothing is served after the key changed")

        let relaunched = manager(defaults, [18000: seed, 18001: other])
        XCTAssertEqual(relaunched.directory.records[otherID]?.pinStatus, .mismatch)

        // Only removing the node lets it be pinned again.
        await seed.setPeers([])
        relaunched.forget(otherID)
        XCTAssertNil(relaunched.directory.records[otherID])
        await seed.setPeers([PeerInfo(addr: "localhost:18001", kind: "node", node_id: "n")])
        relaunched.start()
        try await eventually("pinned anew") { relaunched.directory.records[self.otherID]?.pin == TestKey.pinRSA }
        relaunched.stop()
    }

    func testUserPinIsEnforcedFromTheFirstContact() async throws {
        let node = KeyedNode(key: TestKey.pinA)
        let defaults = try makeDefaults()
        let peers = manager(defaults, [18000: node, 18001: node])

        XCTAssertThrowsError(try peers.addSeed(otherID, pin: "not a pin"))
        XCTAssertNil(peers.directory.records[otherID], "nothing is added with a bad pin")

        peers.removeSeed(seedID)
        try peers.addSeed(seedID, pin: TestKey.pinB)
        peers.start()
        try await eventually("the refusal") { peers.seeds.first?.pinStatus == .mismatch }
        let served = await node.servedUnder
        let contacts = await node.firstContacts
        XCTAssertTrue(served.isEmpty)
        XCTAssertEqual(contacts, 0)
        XCTAssertEqual(manager(defaults, [18000: node]).seeds.first?.pin, TestKey.pinB, "saved")

        // The pin was never verified, so the user may correct it.
        try peers.addSeed(seedID, pin: TestKey.pinA)
        try await eventually("the node") { peers.seeds.first?.isReachable == true }
        XCTAssertEqual(peers.seeds.first?.pinSource, .user)
        XCTAssertThrowsError(try peers.addSeed(seedID, pin: TestKey.pinB))
        XCTAssertEqual(peers.seeds.first?.pin, TestKey.pinA)
        peers.removeSeed(seedID)
        XCTAssertNil(peers.directory.records[seedID])
        peers.stop()
    }
}

// MARK: - Real TLS

/// A minimal HTTPS node on the loopback interface, answering `/identity` and `/inventory`.
private final class TLSNode: Sendable {
    private let listener: NWListener
    private let requests = OSAllocatedUnfairLock(initialState: [String]())

    var paths: [String] { requests.withLock { $0 } }
    var url: URL { URL(string: "https://localhost:\(listener.port!.rawValue)")! }

    init(pkcs12: Data, advertising pin: String, port: NWEndpoint.Port = .any) async throws {
        var items: CFArray?
        let status = SecPKCS12Import(
            pkcs12 as CFData, [kSecImportExportPassphrase: "test"] as CFDictionary, &items
        )
        guard status == errSecSuccess,
              let item = (items as? [[String: Any]])?.first,
              let value = item[kSecImportItemIdentity as String],
              let identity = sec_identity_create(value as! SecIdentity)
        else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity)
        let parameters = NWParameters(tls: tls)
        parameters.allowLocalEndpointReuse = true
        listener = try NWListener(using: parameters, on: port)

        let requests = requests
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, _ in
                guard let data else { return connection.cancel() }
                let words = String(decoding: data, as: UTF8.self).split(separator: " ")
                let path = words.count > 1 ? String(words[1]) : ""
                requests.withLock { $0.append(path) }
                let body = path == "/identity" ? #"{"pin_sha256":"\#(pin)"}"# : #"{"hashes":[]}"#
                let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + "Content-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                connection.send(content: Data(response.utf8), isComplete: true,
                                completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        let listener = listener
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    listener.stateUpdateHandler = nil
                    continuation.resume()
                case .failed(let error):
                    listener.stateUpdateHandler = nil
                    continuation.resume(throwing: error)
                default: break
                }
            }
            listener.start(queue: .global())
        }
    }

    func stop() async {
        let listener = listener
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            listener.stateUpdateHandler = { state in
                if case .cancelled = state {
                    listener.stateUpdateHandler = nil
                    continuation.resume()
                }
            }
            listener.cancel()
        }
    }
}

/// `NodeClient` and its delegate over real TLS connections.
@MainActor
final class NodeClientTLSTests: XCTestCase {
    private func expectMismatch(
        _ client: NodeClient, presented: String, file: StaticString = #filePath, line: UInt = #line
    ) async {
        do {
            _ = try await client.inventory()
            XCTFail("the wrong key was accepted", file: file, line: line)
        } catch NodeError.pinMismatch(let pin) {
            XCTAssertEqual(pin, presented, file: file, line: line)
        } catch {
            XCTFail("unexpected error: \(error)", file: file, line: line)
        }
    }

    func testPinnedAndFirstContactConnections() async throws {
        let node = try await TLSNode(pkcs12: TestKey.identityA, advertising: TestKey.pinA)
        let first = try await NodeClient(baseURL: node.url, pin: nil).firstContactPin()
        XCTAssertEqual(first, TestKey.pinA)
        // A later session must check the key again, not resume the one above unasked.
        await expectMismatch(NodeClient(baseURL: node.url, pin: TestKey.pinB), presented: TestKey.pinA)
        XCTAssertEqual(node.paths, ["/identity"], "the request never left")
        let inventory = try await NodeClient(baseURL: node.url, pin: TestKey.pinA).inventory()
        XCTAssertEqual(inventory, [])
        await node.stop()
    }

    func testFirstContactRefusesAPinThatIsNotThePresentedKey() async throws {
        let node = try await TLSNode(pkcs12: TestKey.identityA, advertising: TestKey.pinB)
        do {
            _ = try await NodeClient(baseURL: node.url, pin: nil).firstContactPin()
            XCTFail("accepted")
        } catch NodeError.identityMismatch {}
        await node.stop()
    }

    func testRestartWithTheSameKeyPassesAndWithAnotherKeyFails() async throws {
        let original = try await TLSNode(pkcs12: TestKey.identityA, advertising: TestKey.pinA)
        let url = original.url
        let port = NWEndpoint.Port(rawValue: UInt16(url.port!))!
        // One client throughout: it keeps whatever the session caches.
        let client = NodeClient(baseURL: url, pin: TestKey.pinA)
        _ = try await client.inventory()
        await original.stop()

        let renewed = try await TLSNode(pkcs12: TestKey.identityARenewed, advertising: TestKey.pinA, port: port)
        _ = try await client.inventory()
        _ = try await NodeClient(baseURL: url, pin: TestKey.pinA).inventory()
        await renewed.stop()

        let impostor = try await TLSNode(pkcs12: TestKey.identityB, advertising: TestKey.pinB, port: port)
        await expectMismatch(client, presented: TestKey.pinB)
        await expectMismatch(NodeClient(baseURL: url, pin: TestKey.pinA), presented: TestKey.pinB)
        XCTAssertEqual(impostor.paths, [])
        await impostor.stop()
    }
}
