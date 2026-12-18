#if canImport(FoundationNetworking) && canImport(AsyncHTTPClient)
import AsyncHTTPClient
import Foundation
// `URLRequest`, `HTTPURLResponse` and `URLError` live here on Linux rather than in Foundation.
import FoundationNetworking
import NIOCore
import NIOHTTP1
import SwiftOAuthCore

/// How the default session's requests are made on Linux: on `AsyncHTTPClient`.
///
/// ``CredentialRequest`` promises that a server which never stops sending costs the client a
/// megabyte. On `URLSession` that held on Apple platforms and did not on Linux.
/// swift-corelibs-foundation queues each chunk it receives as an operation on the delegate's
/// queue and goes on reading; the delegate learns the body has passed the limit when the queue
/// reaches the chunk that crossed it, and the cancel it then asks for waits behind the reading.
/// Measured against a loopback server on two cores, 10 to 28 MB were sent before the connection
/// closed, where the limit is 1 MiB, and on a busy machine a client process grew by hundreds of
/// megabytes. The limit was one in time and not in bytes.
///
/// `AsyncHTTPClient` gives the body as a stream that is read as it is consumed. The loop below
/// counts a chunk before it asks for the next, and stops asking at the limit.
///
/// ## What is the same
///
/// A redirect is not followed and comes back as the response, which ``CredentialRequest/send(_:on:limit:trust:)``
/// turns into ``OAuthRedirectRefused``. A body past the limit, or a declared length past it,
/// throws ``OAuthResponseTooLarge``. A client is made for the one request and shut down after
/// it, so nothing is kept between requests: the default session kept no cookie, credential or
/// cache either, and a `401` with a `WWW-Authenticate` challenge comes back as the answer it is.
/// A failure is a `URLError`, as the other path throws.
///
/// ## What is not
///
/// - No `Accept-Encoding` is sent and a compressed body is not undone, so the limit counts the
///   bytes on the wire. A token endpoint answers with a short JSON object whatever the encoding.
/// - A proxy named in the environment is not used. `URLSession` on Linux asks libcurl, which
///   reads `https_proxy`; `AsyncHTTPClient` does not.
/// - A session passed to ``URLSessionTokenTransport/init(session:)`` is read the same way when its
///   configuration allows (``CredentialRequest/readsOnAsyncHTTPClient(_:)``): its timeout,
///   additional headers and cookie storage are applied. One that names a proxy, holds a stored
///   credential or registers protocol classes keeps `URLSession`, with the size limit counted as
///   the body arrives and the lag above. Its delegate is not consulted on either path.
extension CredentialRequest {

    /// How long a connection attempt may take, and each wait for the next part of the answer.
    /// `URLRequest`'s own default for an idle request is 60 seconds, and a request that names
    /// another timeout is held to that.
    private static let defaultIdleTimeout: TimeInterval = 60

    /// Sends one request on a client of its own and reads no more than `limit` of the answer.
    ///
    /// - Parameters:
    ///   - request: The request: method, headers and body.
    ///   - limit: The most body bytes to accept.
    ///   - endpoint: The request's origin, for ``OAuthResponseTooLarge`` to name.
    ///   - session: The session the request is on: its timeout, additional headers and cookie
    ///     storage are applied. See ``readsOnAsyncHTTPClient(_:)`` for what is not.
    /// - Returns: The body and the response — the `3xx` itself when the answer is a redirect.
    /// - Throws: ``OAuthResponseTooLarge``, or a `URLError` for a request that failed.
    static func boundedLoad(
        _ request: URLRequest,
        limit: Int,
        endpoint: String,
        session: URLSession
    ) async throws -> (Data, URLResponse) {
        guard let url = request.url else { throw URLError(.badURL) }
        let configuration = session.configuration

        // A whole number of seconds between one and an hour: a request that names `nan`,
        // infinity or nothing is held to the default rather than trapping in the conversion.
        // A request that kept `URLRequest`'s own 60 s takes the session's, as it does there.
        let requested = request.timeoutInterval == 60 ? configuration.timeoutIntervalForRequest : request.timeoutInterval
        let timeout = requested.isFinite && requested > 0 ? min(requested, 3_600) : defaultIdleTimeout
        let seconds = Int64(exactly: timeout.rounded(.up)) ?? Int64(defaultIdleTimeout)
        var clientConfiguration = HTTPClient.Configuration()
        clientConfiguration.redirectConfiguration = .disallow
        clientConfiguration.timeout = .init(connect: .seconds(seconds), read: .seconds(seconds))
        // A connection that cannot be made is tried again until the deadline by default, so an
        // endpoint that refuses connections is reported a minute later. `URLSession` reports it
        // at once and so does this, because one request has one person waiting on it.
        clientConfiguration.connectionPool.retryConnectionEstablishment = false
        let client = HTTPClient(eventLoopGroupProvider: .singleton, configuration: clientConfiguration)

        do {
            let answer = try await send(
                request, to: url, on: client, seconds: seconds, limit: limit, endpoint: endpoint,
                configuration: configuration)
            // silent: the answer is in hand; a client that fails to shut down has nothing to add
            try? await client.shutdown()
            return answer
        } catch {
            // silent: the error being thrown is the one that matters
            try? await client.shutdown()
            throw error
        }
    }

    private static func send(
        _ request: URLRequest,
        to url: URL,
        on client: HTTPClient,
        seconds: Int64,
        limit: Int,
        endpoint: String,
        configuration: URLSessionConfiguration
    ) async throws -> (Data, URLResponse) {
        var outgoing = HTTPClientRequest(url: url.absoluteString)
        outgoing.method = HTTPMethod(rawValue: request.httpMethod ?? "GET")
        for (name, value) in request.allHTTPHeaderFields ?? [:] {
            outgoing.headers.replaceOrAdd(name: name, value: value)
        }
        // What the session adds to every request; the request's own header wins.
        for (name, value) in configuration.httpAdditionalHeaders ?? [:] {
            if let name = name as? String, let value = value as? String, !outgoing.headers.contains(name: name) {
                outgoing.headers.add(name: name, value: value)
            }
        }
        // The session's cookies go out, and the answer's are kept, if it has a store and the
        // request does not opt out. The default session has no store, so it sends and keeps none.
        let storage = request.httpShouldHandleCookies ? configuration.httpCookieStorage : nil
        if let storage, configuration.httpShouldSetCookies, !outgoing.headers.contains(name: "Cookie"),
           let cookies = storage.cookies(for: url), !cookies.isEmpty,
           let line = HTTPCookie.requestHeaderFields(with: cookies)["Cookie"] {
            outgoing.headers.add(name: "Cookie", value: line)
        }
        if let body = request.httpBody {
            outgoing.body = .bytes(body)
        }

        let response: HTTPClientResponse
        do {
            response = try await client.execute(outgoing, deadline: .now() + .seconds(seconds))
        } catch {
            throw urlError(for: error)
        }

        // A length declared over the limit is refused before any of the body is read.
        if let declared = response.headers.first(name: "Content-Length").flatMap({ Int($0) }), declared > limit {
            throw OAuthResponseTooLarge(endpoint: endpoint, limit: limit)
        }

        var body = Data()
        do {
            for try await chunk in response.body {
                // The next chunk is not asked for until this one has been counted.
                guard body.count + chunk.readableBytes <= limit else {
                    throw OAuthResponseTooLarge(endpoint: endpoint, limit: limit)
                }
                body.append(contentsOf: chunk.readableBytesView)
            }
        } catch let error as OAuthResponseTooLarge {
            throw error
        } catch {
            throw urlError(for: error)
        }

        var fields: [String: String] = [:]
        for header in response.headers {
            fields[header.name] = fields[header.name].map { "\($0), \(header.value)" } ?? header.value
        }
        guard let http = HTTPURLResponse(
            url: url, statusCode: Int(response.status.code), httpVersion: "HTTP/1.1", headerFields: fields) else {
            throw OAuthError.serverError("the response was not HTTP")
        }
        if let storage, configuration.httpCookieAcceptPolicy != .never {
            storage.setCookies(HTTPCookie.cookies(withResponseHeaderFields: fields, for: url), for: url, mainDocumentURL: nil)
        }
        return (body, http)
    }

    /// The `URLError` a failure of this path is reported as, so a caller sees the same kind of
    /// error whichever way the request was made.
    ///
    /// - Parameter error: What `AsyncHTTPClient` threw.
    /// - Returns: A `URLError` with the original as its underlying error.
    static func urlError(for error: any Error) -> URLError {
        let code: URLError.Code
        if error is CancellationError {
            code = .cancelled
        } else if let failure = error as? HTTPClientError {
            switch failure {
            case .cancelled: code = .cancelled
            case .connectTimeout, .readTimeout, .writeTimeout, .deadlineExceeded, .tlsHandshakeTimeout:
                code = .timedOut
            case .remoteConnectionClosed: code = .networkConnectionLost
            default: code = .cannotConnectToHost
            }
        } else if String(reflecting: type(of: error)).hasPrefix("NIOSSL") {
            // NIOSSL is a dependency of `AsyncHTTPClient`, not of this target.
            code = .secureConnectionFailed
        } else {
            code = .cannotConnectToHost
        }
        return URLError(code, userInfo: [NSUnderlyingErrorKey: error, NSLocalizedDescriptionKey: "\(error)"])
    }
}
#endif
