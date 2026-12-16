import Foundation
import Testing
import CSQLite
@testable import SwiftOAuthProvider

/// Schema 13: `refresh_tokens.key_thumbprint` and `clients.dpop_bound_access_tokens`, for RFC 9449.
///
/// Built the way schema 12 left the database, then reopened: a fresh `:memory:` store is created
/// at the current schema and never migrates from anything.
@Suite("Schema 13 — DPoP binding columns")
struct SchemaThirteenMigrationTests {

    private static func tempPath() -> String {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("oauth-schema13-\(UUID().uuidString).sqlite").path
    }

    private static func run(_ path: String, _ sql: String) throws {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not open \(path)")
        }
        defer { sqlite3_close(db) }
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not run \(sql)")
        }
    }

    private static func column(_ path: String, _ sql: String) throws -> [String?] {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not open \(path)")
        }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not prepare \(sql)")
        }
        var rows: [String?] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            rows.append(sqlite3_column_text(stmt, 0).map { String(cString: $0) })
        }
        return rows
    }

    /// A schema-12 database with one live refresh token and one client, as a deployment that has
    /// never heard of DPoP would hold them.
    private static func schemaTwelveDatabase() throws -> String {
        let path = tempPath()
        _ = try OAuthStorage(path: path, schemaVersion: 12)
        let far = Date().addingTimeInterval(3600).timeIntervalSince1970
        let now = Date().timeIntervalSince1970
        try run(path, """
            INSERT INTO refresh_tokens
              (token_hash, client_id, scope, expires_at, created_at, revoked, subject, grant_id)
            VALUES ('\(OAuthStorage.sha256Hex("legacy"))', 'app', 'read', \(far), \(now), 0, 'alice', 'g1');
            INSERT INTO clients
              (client_id, client_secret, client_name, redirect_uris, grant_types,
               token_endpoint_auth_method, registration_date)
            VALUES ('app', NULL, 'App', '["https://app.example.com/cb"]', '["authorization_code"]', 'none', \(now));
        """)
        return path
    }

    @Test("A schema-12 database gains both columns; the refresh token survives unbound")
    func gainsColumns() async throws {
        let path = try Self.schemaTwelveDatabase()
        #expect(try Self.column(path, "PRAGMA user_version") == ["12"])

        let store = try OAuthStorage(path: path)

        #expect(try Self.column(path, "PRAGMA user_version") == ["14"])
        #expect(try Self.column(path, "SELECT name FROM pragma_table_info('refresh_tokens') WHERE name = 'key_thumbprint'") == ["key_thumbprint"])
        #expect(try Self.column(path, "SELECT name FROM pragma_table_info('clients') WHERE name = 'dpop_bound_access_tokens'") == ["dpop_bound_access_tokens"])
        // The pre-DPoP token is still there, and is not bound: it stays usable without a proof.
        let info = try await store.getRefreshTokenInfo(token: "legacy")
        #expect(info?.grantId == "g1")
        #expect(info?.keyThumbprint == nil)
        // The pre-DPoP client reads as not requiring bound tokens.
        #expect(try await store.getClient(clientId: "app")?.dpopBoundAccessTokens == false)
    }

    @Test("Reopening a schema-13 database changes nothing and does not fail")
    func reopeningIsIdempotent() async throws {
        let path = try Self.schemaTwelveDatabase()
        _ = try OAuthStorage(path: path)
        _ = try OAuthStorage(path: path)
        #expect(try Self.column(path, "PRAGMA user_version") == ["14"])
        #expect(try Self.column(path, "SELECT COUNT(*) FROM pragma_table_info('refresh_tokens') WHERE name = 'key_thumbprint'") == ["1"])
    }

    @Test("A database already at schema 13 is read unharmed by a build that expects 12")
    func rollbackIsABinarySwap() async throws {
        let path = try Self.schemaTwelveDatabase()
        let current: any OAuthProviderStorage = try OAuthStorage(path: path)
        try await current.saveRefreshToken(
            token: "bound", clientId: "app", scope: "read", expiresAt: Date().addingTimeInterval(3600),
            subject: "alice", grantId: "g2", issuedAt: Date(), keyThumbprint: "thumb")
        let older = try OAuthStorage(path: path, schemaVersion: 12)
        #expect(try await older.getRefreshTokenInfo(token: "legacy")?.grantId == "g1")
        #expect(try Self.column(path, "PRAGMA user_version") == ["14"])
    }
}
