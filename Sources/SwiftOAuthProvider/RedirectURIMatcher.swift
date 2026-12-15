import Foundation

/// How a presented redirect URI is compared with a registered one, and what a native client may
/// register — RFC 8252.
///
/// RFC 6749 §3.1.2.3 and OAuth 2.1 require an exact match, and RFC 8252 §8.4 keeps that rule with
/// one exception: for a loopback redirect "an exact match is required except for the port URI
/// component", because a native app listening on a loopback interface cannot know its port
/// until it is running (§7.3: the server "MUST allow any port to be specified at the time of
/// the request for loopback IP redirect URIs").
///
/// The exception applies only to a registered `http` URI whose host is the IP literal
/// `127.0.0.1` or `[::1]`. `localhost` is **not** a loopback literal for *matching*: §8.3
/// recommends against it (it can be remapped, and a name resolves to either family), so a client
/// that registers it gets an exact match, port included. The two literals do not match each other.
///
/// `localhost` **is** accepted at *registration* by a native client (see
/// ``nativeRegistrationProblem(_:)``). §8.3 says NOT RECOMMENDED, which is not a prohibition, and
/// refusing it locked out clients that depend on it, Claude Code among them: it registers
/// `http://localhost:<port>/callback`, and 1.0.0-beta.11 answered that with `400
/// invalid_client_metadata`.
///
/// ## What RFC 8252 asks of this package, and what it leaves to the host
///
/// - **§7.1 private-use schemes, §7.3 loopback, §8.3 and §8.4 registration rules:** enforced, as
///   above.
/// - **§7.2 claimed `https` redirects:** matched as exact strings. Whether a device's operating
///   system really hands that URL to the app that claimed it is the platform's association check
///   (app links, universal links), which an authorization server cannot perform: it never sees
///   the device. This package does not claim to.
/// - **§8.5 client authentication:** a native client is a public client. Registration of a
///   native client that asks for a secret-based `token_endpoint_auth_method` yields `none` and no
///   secret (``OAuthServer/registerClient(_:)``), because the section requires a server to "not
///   accept the secret as proof of the client's identity".
/// - **§8.6 impersonation and auto-approval:** whether a returning native app is approved
///   without asking the user again is a consent decision, and the consent page is the host's
///   (``ConsentPage``). This package never skips consent by itself.
public enum RedirectURIMatcher {

    /// Whether `presented` is acceptable for a client that registered `registered`.
    ///
    /// - Parameters:
    ///   - registered: A redirect URI from the client's registration.
    ///   - presented: The `redirect_uri` of a request.
    /// - Returns: `true` for an exact match, or, for a loopback IP literal over `http`, a match
    ///   in every component but the port.
    public static func matches(registered: String, presented: String) -> Bool {
        if registered == presented { return true }
        guard let reg = URLComponents(string: registered),
              let pre = URLComponents(string: presented),
              reg.scheme == "http", pre.scheme == "http",
              let regHost = loopbackLiteral(reg.host), let preHost = loopbackLiteral(pre.host),
              regHost == preHost else { return false }
        return reg.user == nil && pre.user == nil
            && reg.password == nil && pre.password == nil
            && reg.path == pre.path
            && reg.query == pre.query
            && reg.fragment == nil && pre.fragment == nil
    }

    /// Why a native application may not register `uri`, or `nil` if it may — RFC 8252 §7 and §8.4.
    ///
    /// A native redirect is one of: an `https` URI (§7.2, a claimed URL); an `http` URI whose host
    /// is a loopback IP literal (§7.3) or `localhost` (§8.3 recommends against it but does not
    /// forbid it, and real clients register it); or a private-use scheme whose name contains a
    /// period (§7.1, reverse domain name). §8.4 says a scheme with no period SHOULD be rejected,
    /// and this does. Only the exact name `localhost` is accepted, compared without regard to case:
    /// `localhost.example.com` and `notlocalhost` are ordinary named hosts and stay refused.
    ///
    /// Accepting `localhost` here does **not** make it port-flexible; ``matches(registered:presented:)``
    /// still requires an exact match for it.
    ///
    /// - Parameter uri: A redirect URI from a registration.
    /// - Returns: A reason fit for an error description, or `nil` when the URI is acceptable.
    public static func nativeRegistrationProblem(_ uri: String) -> String? {
        guard let components = URLComponents(string: uri), let scheme = components.scheme?.lowercased(),
              !scheme.isEmpty else {
            return "\(uri) is not an absolute URI."
        }
        switch scheme {
        case "https":
            return nil
        case "http":
            return (loopbackLiteral(components.host) != nil || isLocalhost(components.host)) ? nil
                : "\(uri): a native client may use http only with a loopback IP literal "
                    + "(127.0.0.1 or [::1]) or localhost, not another named host (RFC 8252 §7.3, §8.3)."
        default:
            return scheme.contains(".") ? nil
                : "\(uri): a native client's private-use scheme must be a reverse domain name "
                    + "containing a period, such as com.example.app (RFC 8252 §7.1, §8.4)."
        }
    }

    /// Whether a host is exactly `localhost`, in any case.
    private static func isLocalhost(_ host: String?) -> Bool {
        host?.lowercased() == "localhost"
    }

    /// The loopback IP literal a host names, normalised, or `nil` for any other host.
    private static func loopbackLiteral(_ host: String?) -> String? {
        guard let host else { return nil }
        switch host {
        case "127.0.0.1": return "127.0.0.1"
        case "::1", "[::1]": return "::1"
        default: return nil
        }
    }
}
