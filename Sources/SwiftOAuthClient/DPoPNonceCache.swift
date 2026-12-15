import Foundation
import SwiftOAuthCore

/// The DPoP nonces a client has been given, one per server — RFC 9449 section 8.
///
/// A server that uses nonces answers a proof without its nonce with `use_dpop_nonce` and the nonce
/// to use, and may hand out the next one on any response. Remembering the last one per origin
/// means the next request carries it and does not cost a round trip.
///
/// Keyed by origin (`scheme://host:port`), because a nonce is the server's, and the token
/// endpoint and a resource on another host have different ones. Bounded to ``capacity`` origins,
/// the oldest forgotten first: a client that visits more than that learns a nonce again on its
/// next request, one extra round trip, which is the case section 8 calls self-correcting.
public final class DPoPNonceCache: Sendable {

    /// The most origins remembered.
    public static let capacity = 64

    private struct State: Sendable {
        var nonces: [String: String] = [:]
        /// Origins, oldest first, so the oldest can be forgotten.
        var order: [String] = []
    }

    private let state = Guarded(State())

    /// Creates an empty cache.
    public init() {}

    /// The nonce last given by the server `url` is on, if any.
    ///
    /// - Parameter url: The request URL.
    /// - Returns: The nonce, or `nil` if the server has not given one.
    public func nonce(for url: URL) -> String? {
        guard let origin = Self.origin(of: url) else { return nil }
        return state.withLock { $0.nonces[origin] }
    }

    /// Remembers the nonce a server gave, replacing the one before it.
    ///
    /// - Parameters:
    ///   - nonce: The `DPoP-Nonce` header value.
    ///   - url: The URL the response came from.
    public func record(_ nonce: String, for url: URL) {
        guard let origin = Self.origin(of: url), !nonce.isEmpty else { return }
        state.withLock { current in
            if current.nonces.updateValue(nonce, forKey: origin) == nil {
                current.order.append(origin)
                if current.order.count > Self.capacity {
                    let forgotten = current.order.removeFirst()
                    current.nonces.removeValue(forKey: forgotten)
                }
            }
        }
    }

    /// `scheme://host:port`, lower-cased, with the scheme's default port made explicit so
    /// `https://a.example` and `https://a.example:443` are one server.
    static func origin(of url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased() else { return nil }
        let defaultPort = scheme == "https" ? 443 : (scheme == "http" ? 80 : 0)
        return "\(scheme)://\(host):\(url.port ?? defaultPort)"
    }
}
