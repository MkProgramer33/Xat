import Darwin
import Foundation

/// IPv4 addresses of this device's local-network interfaces.
nonisolated enum LocalAddress {
    struct Interface: Equatable, Sendable {
        var name: String
        var address: UInt32   // host byte order
        var mask: UInt32
    }

    /// Wi-Fi, Ethernet and hotspot interfaces that are up. Cellular and VPNs are left out.
    static func interfaces() -> [Interface] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return [] }
        defer { freeifaddrs(list) }

        func ipv4(_ pointer: UnsafeMutablePointer<sockaddr>) -> UInt32 {
            pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
            }
        }
        return sequence(first: list, next: { $0?.pointee.ifa_next }).compactMap { entry in
            guard let entry = entry?.pointee,
                  let address = entry.ifa_addr, let mask = entry.ifa_netmask,
                  address.pointee.sa_family == UInt8(AF_INET),
                  Int32(entry.ifa_flags) & (IFF_UP | IFF_LOOPBACK) == IFF_UP
            else { return nil }
            let name = String(cString: entry.ifa_name)
            guard name.hasPrefix("en") || name.hasPrefix("bridge") else { return nil }
            return Interface(name: name, address: ipv4(address), mask: ipv4(mask))
        }
    }

    /// The address other phones are most likely to reach (en0, usually Wi-Fi, first).
    static func preferred(_ interfaces: [Interface] = interfaces()) -> String? {
        let usable = interfaces.filter { $0.address >> 16 != 0xA9FE }   // not link-local
        return (usable.first { $0.name == "en0" } ?? usable.first).map { format($0.address) }
    }

    static func format(_ address: UInt32) -> String {
        [24, 16, 8, 0].map { String((address >> $0) & 0xFF) }.joined(separator: ".")
    }

    static func parse(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        return parts.reduce(UInt32(0)) { total, part in
            guard let total, let byte = UInt8(part) else { return nil }
            return total << 8 | UInt32(byte)
        }
    }

    static func isPrivate(_ address: UInt32) -> Bool {
        address >> 24 == 10 || address >> 20 == 0xAC1 || address >> 16 == 0xC0A8 || address >> 16 == 0xA9FE
    }

    /// Splits "a.b.c.d:port" and accepts it only if it is a private address on one of our
    /// subnets. A node must not be able to make the phone dial arbitrary hosts.
    static func localTarget(
        _ text: String, interfaces: [Interface] = interfaces()
    ) -> (host: String, port: UInt16)? {
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, let address = parse(String(parts[0])),
              let port = UInt16(parts[1]), port != 0,
              isPrivate(address),
              interfaces.contains(where: { $0.mask != 0 && address & $0.mask == $0.address & $0.mask })
        else { return nil }
        return (format(address), port)
    }
}
