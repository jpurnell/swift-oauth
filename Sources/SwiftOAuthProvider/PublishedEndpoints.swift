import Foundation

extension OAuthServer {

    /// The URL an endpoint declared in ``ServedCapabilities`` is published as.
    ///
    /// Metadata names endpoints by URL (RFC 8414 §2). A declaration that is one already is
    /// published as written; one that is not (`/revoke`, `revoke`) is completed from the issuer,
    /// as the token endpoint is.
    ///
    /// - Parameter declared: What the deployment declared, or `nil` for an endpoint it does not serve.
    /// - Returns: The URL, or `nil` where nothing was declared.
    func publishedURL(_ declared: String?) -> String? {
        guard let declared, !declared.isEmpty, URL(string: declared)?.scheme == nil,
              !declared.hasPrefix("//") else { return declared }
        var base = issuer
        while base.hasSuffix("/") { base.removeLast() }
        return base + "/" + declared.drop(while: { $0 == "/" })
    }
}
