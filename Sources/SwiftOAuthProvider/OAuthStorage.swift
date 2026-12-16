import Foundation
import SwiftOAuthCore
import CSQLite
import Crypto
#if canImport(os)
import os
#endif

/// Thread-safe OAuth 2.0 storage using SQLite
///
/// Provides persistent storage for OAuth clients, authorization codes,
/// and tokens. Uses SQLite for storage and an actor for thread safety.
///
/// ## Overview
///
/// `OAuthStorage` handles all persistent data for the OAuth server:
/// - Client registrations
/// - Authorization codes (short-lived, single-use)
/// - Access tokens (hashed for security)
/// - Refresh tokens (hashed for security)
///
/// ## Security
///
/// Tokens are never stored in plain text. Only SHA-256 hashes are persisted,
/// so even if the database is compromised, tokens cannot be extracted.
///
/// ## Example
///
/// ```swift
/// func persist(client: RegisteredClient, token: String) async throws {
///     let storage = try OAuthStorage(path: "~/.businessmath-mcp/oauth.db")
///
///     // Store a client
///     try await storage.saveClient(client)
///
///     // Validate a token
///     let result = try await storage.validateAccessToken(token: token)
///     if result.isValid {
///         // Token is valid
///     }
/// }
/// ```
public actor OAuthStorage {

    // MARK: - Properties

    /// Owns the open SQLite handle and closes it when the last reference goes. It is held as
    /// this actor's isolated state, so every use of the handle is serialized by the actor.
    private let handle: DatabaseHandle
    private var db: OpaquePointer { handle.pointer }
    private let path: String

    // MARK: - Initialization

    /// Creates a new OAuth storage instance
    ///
    /// - Parameters:
    ///   - path: Path to the SQLite database file.
    ///     Use ":memory:" for an in-memory database (useful for testing).
    ///   - schemaVersion: The schema version to bring the database up to. Defaults to
    ///     ``currentSchemaVersion``. A lower value exists so a test can produce a database as
    ///     an earlier release left it, which is the only way to exercise a migration.
    ///   - busyTimeout: How long, in seconds, a statement waits for another connection's lock
    ///     before giving up. Defaults to ``defaultBusyTimeout``. Without a wait, two processes
    ///     sharing one file fail whenever their writes meet; a wait that still expires is thrown
    ///     as `OAuthError.temporarilyUnavailable` (HTTP 503), never as a missing row.
    ///     Zero restores SQLite's fail-immediately behaviour. The wait is one budget shared by the
    ///     calls queued on this actor, not a fresh wait per call: once a wait has expired, the
    ///     calls behind it fail at once rather than each waiting again. The default is 2 s
    ///     because a legitimate write window is milliseconds.
    ///   - journalMode: ``JournalMode/unchanged`` (the default) leaves the file's journal mode
    ///     alone; ``JournalMode/wal`` switches it, persistently. See ``JournalMode``.
    /// - Throws: `OAuthStorageError` if database cannot be opened
    public init(
        path: String,
        schemaVersion: Int = OAuthStorage.currentSchemaVersion,
        busyTimeout: TimeInterval = OAuthStorage.defaultBusyTimeout,
        journalMode: JournalMode = .unchanged
    ) throws {
        self.path = path

        // Create parent directory if needed
        if path != ":memory:" {
            let directoryURL = URL(fileURLWithPath: (path as NSString).deletingLastPathComponent).standardized
            if !directoryURL.path.isEmpty {
                try FileManager.default.createDirectory(
                    at: directoryURL,
                    withIntermediateDirectories: true
                )
            }
        }

        // Open database
        var dbHandle: OpaquePointer?
        if sqlite3_open(path, &dbHandle) != SQLITE_OK {
            let error = dbHandle.map { String(cString: sqlite3_errmsg($0)) } ?? "Unknown error"
            if let db = dbHandle {
                sqlite3_close(db)
            }
            throw OAuthStorageError.databaseError("Failed to open database: \(error)")
        }

        guard let validDb = dbHandle else {
            throw OAuthStorageError.databaseError("Database handle is nil")
        }

        // Before anything touches the file, so the schema statements below wait for a lock too.
        guard busyTimeout.isFinite, busyTimeout >= 0, busyTimeout <= 86_400 else {
            sqlite3_close(validDb)
            throw OAuthStorageError.databaseError(
                "busyTimeout must be between 0 and 86400 seconds, not \(busyTimeout).")
        }
        let budget = busyTimeout > 0 ? BusyBudget(timeout: busyTimeout) : nil
        self.handle = DatabaseHandle(validDb, budget: budget)
        if let budget {
            // Not `sqlite3_busy_timeout`: that sleeps the full timeout for every statement, and
            // this actor runs statements one at a time, so N callers queued behind one held lock
            // waited N x timeout. The handler lets the waiting calls share one budget.
            let installed = sqlite3_busy_handler(
                validDb, busyHandlerCallback, Unmanaged.passUnretained(budget).toOpaque())
            guard installed == SQLITE_OK else {
                throw storageFailure(validDb, "Failed to set the busy handler")
            }
        }
        if journalMode == .wal {
            try Self.executeStatic(db: validDb, sql: "PRAGMA journal_mode = WAL")
        }

        // Enable foreign keys and create tables
        try Self.initializeDatabase(db: validDb, targetVersion: schemaVersion)
    }

    /// How many statements have met a lock, and how many seconds they slept for it in all.
    /// Internal: for tests of the shared wait budget.
    func busyWaitStatistics() -> (statements: Int, seconds: TimeInterval) {
        (handle.budget?.blockedStatements ?? 0, handle.budget?.secondsSlept ?? 0)
    }

    /// How long a statement waits for another connection's lock by default, in seconds.
    public static let defaultBusyTimeout: TimeInterval = 2

    /// The journal mode ``init(path:schemaVersion:busyTimeout:journalMode:)`` puts the file in.
    ///
    /// WAL is a property of the database file, not of the connection: once set it persists
    /// until someone sets it back. That is why it is opt-in.
    public enum JournalMode: Sendable, Equatable {
        /// Leave the file as it is. An existing deployment keeps the rollback journal it has.
        case unchanged
        /// Write-ahead logging: readers no longer block the writer or the reverse. It adds
        /// `-wal` and `-shm` files beside the database, requires every process sharing the file
        /// to be on the same host and a local filesystem (the index is shared memory), and is
        /// undone only by `PRAGMA journal_mode = DELETE` with no other connection open.
        case wal
    }

    /// The schema this build expects.
    ///
    /// Raised whenever the shape of a table changes. Version 1 added `access_tokens.audience`
    /// for RFC 8707; version 2 added `device_codes` for RFC 8628; version 3 added
    /// `pushed_requests` for RFC 9126; version 4 added `access_tokens.key_thumbprint` and
    /// `dpop_proofs` for RFC 9449; version 5 added `access_tokens.certificate_thumbprint`
    /// for RFC 8705; version 6 added `authorization_codes.audience`, closing the RFC 8707
    /// authorization-endpoint gap 0.8.0 left open; version 7 replaced every plaintext
    /// `clients.client_secret` with its SHA-256 and added `clients.scope_ceiling`; version 8
    /// added `clients.application_type`, which until then was dropped on save; version 9 added
    /// `subject` to `access_tokens`, `refresh_tokens` and `authorization_codes`, so a token can
    /// say whose it is (RFC 7662 `sub`); version 10 hashed `device_codes.user_code` and added
    /// `device_codes.denied`, `last_polled_at` and `poll_interval` for RFC 8628 §3.5;
    /// version 11 indexed the `subject` columns, so revoking everything a user holds is a lookup
    /// and not a table scan, and added `grant_id` to `access_tokens` and `refresh_tokens` and `rotated_at` to
    /// `refresh_tokens`; version 12 added `refresh_tokens.replaced_by`, the successor a spent
    /// token was exchanged for, which the refresh grace window reads; version 13 added
    /// `refresh_tokens.key_thumbprint`, the DPoP key a public client's refresh token is bound to,
    /// and `clients.dpop_bound_access_tokens`, RFC 9449 section 5.2.
    public static let currentSchemaVersion = 14

    /// Static helper to initialize database schema (runs before actor isolation)
    ///
    /// - Parameters:
    ///   - db: The open database.
    ///   - targetVersion: The schema version to bring the database up to. Defaults to
    ///     ``currentSchemaVersion``; a lower value exists so a test can produce a database as
    ///     an earlier release left it, which is the only way to exercise a migration.
    private static func initializeDatabase(db: OpaquePointer, targetVersion: Int) throws {
        try executeStatic(db: db, sql: "PRAGMA foreign_keys = ON")

        // Clients table
        try executeStatic(db: db, sql: """
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                client_secret TEXT,
                client_name TEXT NOT NULL,
                redirect_uris TEXT NOT NULL,
                grant_types TEXT NOT NULL,
                token_endpoint_auth_method TEXT NOT NULL,
                registration_date REAL NOT NULL
            )
        """)

        // Authorization codes table
        try executeStatic(db: db, sql: """
            CREATE TABLE IF NOT EXISTS authorization_codes (
                code TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scope TEXT,
                code_challenge TEXT,
                code_challenge_method TEXT,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                consumed INTEGER DEFAULT 0
            )
        """)

        // Access tokens table (stores hash, not raw token)
        try executeStatic(db: db, sql: """
            CREATE TABLE IF NOT EXISTS access_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                scope TEXT,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                revoked INTEGER DEFAULT 0
            )
        """)

        // Refresh tokens table (stores hash, not raw token)
        try executeStatic(db: db, sql: """
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                scope TEXT,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                revoked INTEGER DEFAULT 0
            )
        """)

        // CSRF tokens table
        try executeStatic(db: db, sql: """
            CREATE TABLE IF NOT EXISTS csrf_tokens (
                token TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                consumed INTEGER DEFAULT 0
            )
        """)

        // Indexes
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_access_tokens_expires ON access_tokens(expires_at)")
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at)")
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON authorization_codes(expires_at)")
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_access_tokens_client ON access_tokens(client_id)")
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_client ON refresh_tokens(client_id)")
        try executeStatic(db: db, sql: "CREATE INDEX IF NOT EXISTS idx_csrf_tokens_expires ON csrf_tokens(expires_at)")

        try migrate(db: db, to: targetVersion)
    }

    /// Brings an existing database up to `targetVersion`.
    ///
    /// The tables above are created with `CREATE TABLE IF NOT EXISTS`, which is why this is
    /// needed and why its absence would have been hard to notice: on a fresh database the
    /// `CREATE` includes every column and everything works, while on a database that already
    /// exists the `CREATE` is skipped entirely and a newly added column never appears. The
    /// failure would then be a query naming a column that is not there — at runtime, on
    /// deployed installations only, and never in a test that starts from `:memory:`.
    ///
    /// `PRAGMA user_version` is SQLite's own slot for this and costs nothing to read.
    private static func migrate(db: OpaquePointer, to targetVersion: Int) throws {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to read the schema version")
        }
        var version = 0
        if try stepReturnsRow(stmt) {
            version = Int(sqlite3_column_int(stmt, 0))
        }
        sqlite3_finalize(stmt)

        // Version 1: RFC 8707 — the audience a token was issued for.
        //
        // Added rather than recreated, so existing tokens survive. A token issued before
        // audiences existed has none, which is the honest answer: it was never bound to one.
        //
        // The `CREATE TABLE` above deliberately does NOT include this column. If it did, a
        // fresh database would get it from the create and never take this path, so the
        // migration would only ever run on upgrades — the case hardest to test and easiest to
        // ship broken. Leaving it out means every database, new or old, arrives here.
        if version < 1 && targetVersion >= 1 {
            if try !columnExists(db: db, table: "access_tokens", column: "audience") {
                try executeStatic(db: db, sql: "ALTER TABLE access_tokens ADD COLUMN audience TEXT")
            }
        }

        // Version 2: RFC 8628 — the device grant's codes.
        //
        // A whole table rather than a column, and created here rather than alongside the
        // others for the same reason: a database that already exists skips every
        // `CREATE TABLE IF NOT EXISTS` in the schema block, so a table added there would never
        // appear on an upgrade. `IF NOT EXISTS` still, so running it twice is safe.
        if version < 2 && targetVersion >= 2 {
            try executeStatic(db: db, sql: """
                CREATE TABLE IF NOT EXISTS device_codes (
                    device_code_hash TEXT PRIMARY KEY,
                    user_code TEXT NOT NULL UNIQUE,
                    client_id TEXT NOT NULL,
                    scope TEXT,
                    subject TEXT,
                    approved INTEGER DEFAULT 0,
                    redeemed INTEGER DEFAULT 0,
                    expires_at REAL NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            try executeStatic(
                db: db,
                sql: "CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes(expires_at)")
        }

        // Version 3: RFC 9126 — pushed authorization requests.
        if version < 3 && targetVersion >= 3 {
            try executeStatic(db: db, sql: """
                CREATE TABLE IF NOT EXISTS pushed_requests (
                    request_uri_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    scope TEXT,
                    state TEXT,
                    code_challenge TEXT,
                    code_challenge_method TEXT,
                    consumed INTEGER DEFAULT 0,
                    expires_at REAL NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            try executeStatic(
                db: db,
                sql: "CREATE INDEX IF NOT EXISTS idx_pushed_requests_expires ON pushed_requests(expires_at)")
        }

        // Version 4: RFC 9449 — the key a token is bound to, and the proofs already seen.
        if version < 4 && targetVersion >= 4 {
            if try !columnExists(db: db, table: "access_tokens", column: "key_thumbprint") {
                try executeStatic(
                    db: db, sql: "ALTER TABLE access_tokens ADD COLUMN key_thumbprint TEXT")
            }
            // One row per proof, kept only until the proof could no longer be fresh. Keeping
            // them forever would grow without bound; forgetting too early re-opens the replay
            // window. The expiry is what makes the table finite.
            try executeStatic(db: db, sql: """
                CREATE TABLE IF NOT EXISTS dpop_proofs (
                    jti TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                )
            """)
            try executeStatic(
                db: db,
                sql: "CREATE INDEX IF NOT EXISTS idx_dpop_proofs_expires ON dpop_proofs(expires_at)")
        }

        // Version 5: RFC 8705 — the certificate a token is bound to.
        //
        // A second column rather than a reuse of `key_thumbprint`: the two are different
        // identifiers of different things — a JWK thumbprint of a key the client generated,
        // against a SHA-256 of a certificate someone issued — and a single column would make
        // "which kind of binding is this" a question the schema could not answer.
        if version < 5 && targetVersion >= 5 {
            if try !columnExists(db: db, table: "access_tokens", column: "certificate_thumbprint") {
                try executeStatic(
                    db: db,
                    sql: "ALTER TABLE access_tokens ADD COLUMN certificate_thumbprint TEXT")
            }
        }

        // Version 6: RFC 8707 — the audience an authorization code was granted for.
        //
        // Without it the audience is decided at redemption, so a client can name one resource
        // at `/authorize` — the one the user saw and consented to — and a different one at
        // `/token`, with nothing on the code to contradict it.
        if version < 6 && targetVersion >= 6 {
            if try !columnExists(db: db, table: "authorization_codes", column: "audience") {
                try executeStatic(
                    db: db, sql: "ALTER TABLE authorization_codes ADD COLUMN audience TEXT")
            }
        }

        // Version 7: client secrets at rest are hashes, as tokens already were.
        //
        // Every existing secret is hashed in place, so each client keeps working with the
        // secret it holds and none stays readable on disk. One transaction, with the version
        // bump inside it: a crash part-way through must leave either every secret plaintext
        // at version 6 or every secret hashed at version 7. Anything between would be hashed
        // a second time on the next open, locking those clients out for good.
        //
        // The same version adds `clients.scope_ceiling`: the most a client may be granted,
        // set by an operator. Existing clients have none, which is what they had.
        if version < 7 && targetVersion >= 7 {
            try executeStatic(db: db, sql: "BEGIN IMMEDIATE")
            do {
                if try !columnExists(db: db, table: "clients", column: "scope_ceiling") {
                    try executeStatic(
                        db: db, sql: "ALTER TABLE clients ADD COLUMN scope_ceiling TEXT")
                }
                try hashPlaintextClientSecrets(db: db)
                try executeStatic(db: db, sql: "PRAGMA user_version = 7")
                try executeStatic(db: db, sql: "COMMIT")
            } catch let migrationError {
                // Reported rather than swallowed: a failed rollback leaves the transaction
                // open on this connection, and the caller needs to know that too.
                do {
                    try executeStatic(db: db, sql: "ROLLBACK")
                } catch {
                    throw OAuthStorageError.databaseError(
                        "Hashing client secrets failed (\(migrationError)) and the rollback "
                        + "failed too (\(error)).")
                }
                throw migrationError
            }
        }

        // Version 8: `clients.application_type` (RFC 7591 / OpenID registration). There was no
        // column for it, so every client read back was `.web`, a native one included. Existing
        // rows stay NULL, which reads as `.web` — what every read of them returned before.
        if version < 8 && targetVersion >= 8 {
            if try !columnExists(db: db, table: "clients", column: "application_type") {
                try executeStatic(
                    db: db, sql: "ALTER TABLE clients ADD COLUMN application_type TEXT")
            }
        }

        // Version 9: who a token, refresh token or authorization code was issued for — the
        // resource owner, RFC 7662's `sub`. Existing rows stay NULL: nobody was recorded for
        // them, and inventing someone would be worse than naming nobody.
        if version < 9 && targetVersion >= 9 {
            for table in ["access_tokens", "refresh_tokens", "authorization_codes"] {
                if try !columnExists(db: db, table: table, column: "subject") {
                    try executeStatic(db: db, sql: "ALTER TABLE \(table) ADD COLUMN subject TEXT")
                }
            }
        }

        // Version 10: RFC 8628 §3.5 and §6.1. A user's refusal (`denied`), the pace a device is
        // polling at (`last_polled_at`, and `poll_interval`, which `slow_down` widens), and the
        // user code kept as the SHA-256 of its canonical form rather than as the code — looked
        // up by digest, so neither a database read nor the lookup's timing yields a code to
        // type. One transaction with the version bump inside it, as version 7: a crash part-way
        // must not leave some codes hashed and the rest about to be hashed a second time.
        if version < 10 && targetVersion >= 10 {
            try executeStatic(db: db, sql: "BEGIN IMMEDIATE")
            do {
                let added: [(String, String)] = [
                    ("denied", "INTEGER DEFAULT 0"),
                    ("last_polled_at", "REAL"),
                    ("poll_interval", "REAL")
                ]
                for (column, type) in added {
                    if try !columnExists(db: db, table: "device_codes", column: column) {
                        try executeStatic(
                            db: db, sql: "ALTER TABLE device_codes ADD COLUMN \(column) \(type)")
                    }
                }
                try hashPlaintextUserCodes(db: db)
                try executeStatic(db: db, sql: "PRAGMA user_version = 10")
                try executeStatic(db: db, sql: "COMMIT")
            } catch let migrationError {
                do {
                    try executeStatic(db: db, sql: "ROLLBACK")
                } catch {
                    throw OAuthStorageError.databaseError(
                        "Hashing user codes failed (\(migrationError)) and the rollback "
                        + "failed too (\(error)).")
                }
                throw migrationError
            }
        }

        // Version 11: revoking by subject (`revokeAllTokens(forSubject:)`) updates by `subject`,
        // which without an index reads every row of four tables. `IF NOT EXISTS`, so running it
        // twice is safe. A one-way migration: a build that expects schema 10 will not be told
        // to open a database at 11, and no downgrade is provided or tested.
        //
        // The same version adds `grant_id` to the two token tables: the authorization a token
        // was issued under, so revoking one refresh token can end the access tokens made from it
        // (RFC 7009 §2.1) and a refresh-token replay can end the whole line (RFC 9700 §4.14.2).
        // Existing rows stay NULL: a grant is recorded when a token is issued, nothing was
        // recorded for these, and linking them by guesswork (same client and subject) could end
        // a session that is not the one that was compromised. A NULL-grant token revokes
        // individually, as before.
        if version < 11 && targetVersion >= 11 {
            for table in ["access_tokens", "refresh_tokens"] {
                if try !columnExists(db: db, table: table, column: "grant_id") {
                    try executeStatic(db: db, sql: "ALTER TABLE \(table) ADD COLUMN grant_id TEXT")
                }
                try executeStatic(
                    db: db,
                    sql: "CREATE INDEX IF NOT EXISTS idx_\(table)_grant ON \(table)(grant_id)")
            }
            // When a refresh token was exchanged for its replacement (RFC 9700 §4.14.2). NULL
            // is a token not yet used, which is every existing row and every token issued under
            // `.reusable`. The row is kept, not deleted, so that presenting it again can be told
            // from presenting a token that never existed.
            if try !columnExists(db: db, table: "refresh_tokens", column: "rotated_at") {
                try executeStatic(db: db, sql: "ALTER TABLE refresh_tokens ADD COLUMN rotated_at REAL")
            }
            for table in ["access_tokens", "refresh_tokens", "authorization_codes", "device_codes"] {
                try executeStatic(
                    db: db,
                    sql: "CREATE INDEX IF NOT EXISTS idx_\(table)_subject ON \(table)(subject)")
            }
        }

        // Version 12: the refresh grace window (`2026-11-20_RefreshGraceWindow.md`). The digest of
        // the token a refresh token was exchanged for, so a retry after a lost response can find
        // the successor nobody received and see whether it was ever presented. NULL is "no
        // successor recorded", which is every row from before this version: such a token is
        // never regranted, so an upgraded database behaves as schema 11 did until its tokens
        // rotate again. Additive and nullable, so unlike 8 to 11 a build that expects schema 11
        // reads this database unharmed and a rollback is a binary swap.
        if version < 12 && targetVersion >= 12 {
            if try !columnExists(db: db, table: "refresh_tokens", column: "replaced_by") {
                try executeStatic(db: db, sql: "ALTER TABLE refresh_tokens ADD COLUMN replaced_by TEXT")
            }
        }

        // Version 13: DPoP (RFC 9449). Both columns are additive and nullable or defaulted, so
        // a build that expects schema 12 reads this database unharmed and a rollback is a
        // binary swap. NULL `key_thumbprint` is a refresh token that was never bound, which is
        // every existing row: it stays usable with or without a proof. A client row without the
        // flag does not require bound tokens, which is what it asked for when it registered.
        if version < 13 && targetVersion >= 13 {
            if try !columnExists(db: db, table: "refresh_tokens", column: "key_thumbprint") {
                try executeStatic(db: db, sql: "ALTER TABLE refresh_tokens ADD COLUMN key_thumbprint TEXT")
            }
            if try !columnExists(db: db, table: "clients", column: "dpop_bound_access_tokens") {
                try executeStatic(
                    db: db,
                    sql: "ALTER TABLE clients ADD COLUMN dpop_bound_access_tokens INTEGER NOT NULL DEFAULT 0")
            }
        }

        // Version 14: RFC 9449 section 10 — the key an authorization request named. Nullable, so
        // a build that expects schema 13 reads this database unharmed. NULL is an unbound code.
        if version < 14 && targetVersion >= 14 {
            for table in ["authorization_codes", "pushed_requests"] {
                if try !columnExists(db: db, table: table, column: "dpop_jkt") {
                    try executeStatic(db: db, sql: "ALTER TABLE \(table) ADD COLUMN dpop_jkt TEXT")
                }
            }
        }

        if version < targetVersion {
            try executeStatic(db: db, sql: "PRAGMA user_version = \(targetVersion)")
        }
    }

    /// Replaces each `clients.client_secret` with its SHA-256. Run once, by the version 7
    /// migration, inside its transaction.
    private static func hashPlaintextClientSecrets(db: OpaquePointer) throws {
        var select: OpaquePointer?
        defer { sqlite3_finalize(select) }
        guard sqlite3_prepare_v2(
            db, "SELECT client_id, client_secret FROM clients WHERE client_secret IS NOT NULL",
            -1, &select, nil) == SQLITE_OK
        else {
            throw OAuthStorageError.databaseError("Failed to read client secrets.")
        }
        var rows: [(clientId: String, hash: String)] = []
        while try stepReturnsRow(select) {
            guard let id = sqlite3_column_text(select, 0),
                  let secret = sqlite3_column_text(select, 1) else { continue }
            rows.append((String(cString: id), sha256Hex(String(cString: secret))))
        }

        var update: OpaquePointer?
        defer { sqlite3_finalize(update) }
        guard sqlite3_prepare_v2(
            db, "UPDATE clients SET client_secret = ? WHERE client_id = ?",
            -1, &update, nil) == SQLITE_OK
        else {
            throw OAuthStorageError.databaseError("Failed to prepare the secret migration.")
        }
        for row in rows {
            sqlite3_reset(update)
            sqlite3_bind_text(update, 1, row.hash, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(update, 2, row.clientId, -1, SQLITE_TRANSIENT)
            guard sqlite3_step(update) == SQLITE_DONE else {
                throw storageFailure(db, "Failed to hash a client secret.")
            }
        }
    }

    /// Replaces each `device_codes.user_code` with the SHA-256 of its canonical form. Run once,
    /// by the version 10 migration, inside its transaction.
    private static func hashPlaintextUserCodes(db: OpaquePointer) throws {
        var select: OpaquePointer?
        defer { sqlite3_finalize(select) }
        guard sqlite3_prepare_v2(
            db, "SELECT device_code_hash, user_code FROM device_codes", -1, &select, nil
        ) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("Failed to read user codes.")
        }
        var rows: [(key: String, hash: String)] = []
        while try stepReturnsRow(select) {
            guard let key = sqlite3_column_text(select, 0),
                  let code = sqlite3_column_text(select, 1) else { continue }
            rows.append((String(cString: key), userCodeDigest(String(cString: code))))
        }

        var update: OpaquePointer?
        defer { sqlite3_finalize(update) }
        guard sqlite3_prepare_v2(
            db, "UPDATE device_codes SET user_code = ? WHERE device_code_hash = ?",
            -1, &update, nil) == SQLITE_OK
        else {
            throw OAuthStorageError.databaseError("Failed to prepare the user-code migration.")
        }
        for row in rows {
            sqlite3_reset(update)
            sqlite3_bind_text(update, 1, row.hash, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(update, 2, row.key, -1, SQLITE_TRANSIENT)
            guard sqlite3_step(update) == SQLITE_DONE else {
                throw storageFailure(db, "Failed to hash a user code.")
            }
        }
    }

    /// What is stored, and looked up, for a user code: the SHA-256 of its canonical form.
    ///
    /// Canonical first (RFC 8628 §6.1 — case and punctuation do not matter), so `wdjb mjht`
    /// finds `WDJB-MJHT`. An input that cannot be a user code is hashed as given, which matches
    /// nothing this server issued.
    static func userCodeDigest(_ userCode: String) -> String {
        sha256Hex(TokenGenerator.normalizedUserCode(userCode) ?? userCode)
    }

    /// Whether a table already has a column, so a migration can be run twice safely.
    private static func columnExists(db: OpaquePointer, table: String, column: String) throws -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &stmt, nil) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("Failed to inspect \(table).")
        }
        while try stepReturnsRow(stmt) {
            if let name = sqlite3_column_text(stmt, 1), String(cString: name) == column {
                return true
            }
        }
        return false
    }

    /// Static SQL execution helper for initialization
    private static func executeStatic(db: OpaquePointer, sql: String) throws {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare")
        }

        let result = sqlite3_step(stmt)
        if result != SQLITE_DONE && result != SQLITE_ROW {
            throw storageFailure(db, "Execution failed")
        }
    }

    // MARK: - Schema

    /// Lists all tables in the database. Internal: a test's view of the schema, not a store's API.
    func listTables() throws -> [String] {
        var tables: [String] = []
        var stmt: OpaquePointer?

        let sql = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"

        if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
            while try stepReturnsRow(stmt) {
                if let name = sqlite3_column_text(stmt, 0) {
                    tables.append(String(cString: name))
                }
            }
        }
        sqlite3_finalize(stmt)

        return tables
    }

    // MARK: - Client Operations

    /// Saves or updates a client registration
    ///
    /// The secret, when there is one, is stored as its SHA-256 and never returned: a client read
    /// back by ``getClient(clientId:)`` has `clientSecret == nil`. Saving such a client again
    /// keeps the secret already stored, so updating a client's other fields cannot erase its
    /// credential; saving one with a secret replaces it. A client saved with
    /// `token_endpoint_auth_method` `none` keeps no secret at all.
    public func saveClient(_ client: RegisteredClient) throws {
        let redirectUris = try encodeJSON(client.redirectUris)
        let grantTypes = try encodeJSON(client.grantTypes)

        try execute("""
            INSERT INTO clients
            (client_id, client_secret, client_name, redirect_uris, grant_types,
             token_endpoint_auth_method, registration_date, scope_ceiling, application_type,
             dpop_bound_access_tokens)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_id) DO UPDATE SET
                client_secret = CASE
                    WHEN excluded.token_endpoint_auth_method = 'none' THEN NULL
                    ELSE COALESCE(excluded.client_secret, clients.client_secret)
                END,
                client_name = excluded.client_name,
                redirect_uris = excluded.redirect_uris,
                grant_types = excluded.grant_types,
                token_endpoint_auth_method = excluded.token_endpoint_auth_method,
                registration_date = excluded.registration_date,
                scope_ceiling = excluded.scope_ceiling,
                application_type = excluded.application_type,
                dpop_bound_access_tokens = excluded.dpop_bound_access_tokens
        """, parameters: [
            client.clientId,
            client.clientSecret.map(Self.sha256Hex) as Any,
            client.clientName,
            redirectUris,
            grantTypes,
            client.tokenEndpointAuthMethod,
            client.registrationDate.timeIntervalSince1970,
            client.scopeCeiling.map { $0.sorted().joined(separator: " ") } as Any,
            client.applicationType.rawValue,
            client.dpopBoundAccessTokens ? 1 : 0
        ])
    }

    /// Retrieves a client by ID
    public func getClient(clientId: String) throws -> RegisteredClient? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = "SELECT * FROM clients WHERE client_id = ?"

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_text(stmt, 1, clientId, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return nil
        }

        return try parseClient(from: stmt)
    }

    /// Whether `presented` is the secret this client was registered with.
    ///
    /// Compares hashes in constant time. `false` for an unknown client and for a client with
    /// no secret, so a public client can never authenticate as a confidential one.
    public func clientSecretMatches(clientId: String, presented: String) throws -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = "SELECT client_secret FROM clients WHERE client_id = ?"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, clientId, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt),
              let stored = sqlite3_column_text(stmt, 0) else {
            return false
        }
        return TokenGenerator.timingSafeCompare(Self.sha256Hex(presented), String(cString: stored))
    }

    /// Deletes a client and all associated tokens
    public func deleteClient(clientId: String) throws {
        try execute("DELETE FROM access_tokens WHERE client_id = ?", parameters: [clientId])
        try execute("DELETE FROM refresh_tokens WHERE client_id = ?", parameters: [clientId])
        try execute("DELETE FROM authorization_codes WHERE client_id = ?", parameters: [clientId])
        try execute("DELETE FROM clients WHERE client_id = ?", parameters: [clientId])
    }

    // MARK: - Authorization Code Operations

    /// Saves an authorization code
    public func saveAuthorizationCode(_ code: AuthorizationCode) throws {
        try execute("""
            INSERT OR REPLACE INTO authorization_codes
            (code, client_id, redirect_uri, scope, code_challenge, code_challenge_method,
             expires_at, created_at, consumed, audience, subject, dpop_jkt)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        """, parameters: [
            code.code,
            code.clientId,
            code.redirectUri,
            code.scope as Any,
            code.codeChallenge as Any,
            code.codeChallengeMethod as Any,
            code.expiresAt.timeIntervalSince1970,
            code.createdAt.timeIntervalSince1970,
            code.audience?.absoluteString as Any,
            code.subject as Any,
            code.dpopJkt as Any
        ])
    }

    /// Retrieves an authorization code without consuming it. Internal: the public way to take a single-use
    /// code is ``consumeAuthorizationCode(code:)``, and a public read that does not spend it is the
    /// check-then-use this store's contract rules out.
    func getAuthorizationCode(code: String) throws -> AuthorizationCode? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = "SELECT * FROM authorization_codes WHERE code = ? AND consumed = 0"

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_text(stmt, 1, code, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return nil
        }

        return parseAuthorizationCode(from: stmt)
    }

    /// Retrieves and marks an authorization code as consumed (single-use)
    public func consumeAuthorizationCode(code: String) throws -> AuthorizationCode? {
        guard let authCode = try getAuthorizationCode(code: code) else {
            return nil
        }

        try execute(
            "UPDATE authorization_codes SET consumed = 1 WHERE code = ?",
            parameters: [code]
        )

        return authCode
    }

    // MARK: - CSRF Token Operations

    /// Generates a CSRF token for consent page protection
    ///
    /// - Parameters:
    ///   - clientId: Client requesting authorization
    ///   - redirectUri: Redirect URI from authorization request
    ///   - expiresIn: Token lifetime in seconds (default: 10 minutes)
    /// - Returns: The generated CSRF token
    /// - Throws: `OAuthStorageError` if token cannot be stored
    public func generateCSRFToken(
        clientId: String,
        redirectUri: String,
        expiresIn: TimeInterval = 600 // 10 minutes
    ) throws -> String {
        try generateCSRFToken(
            clientId: clientId, redirectUri: redirectUri, expiresIn: expiresIn, now: Date())
    }

    /// Issues a CSRF token whose lifetime runs from `now`, the clock ``OAuthServer`` is judged by.
    public func generateCSRFToken(
        clientId: String,
        redirectUri: String,
        expiresIn: TimeInterval,
        now: Date
    ) throws -> String {
        // Generate cryptographically secure random token
        let token = generateSecureToken(length: 32)
        let expiresAt = now.addingTimeInterval(expiresIn)

        try execute("""
            INSERT INTO csrf_tokens (token, client_id, redirect_uri, expires_at, created_at, consumed)
            VALUES (?, ?, ?, ?, ?, 0)
        """, parameters: [
            token,
            clientId,
            redirectUri,
            expiresAt.timeIntervalSince1970,
            now.timeIntervalSince1970
        ])

        return token
    }

    /// Validates and consumes a CSRF token (single-use)
    ///
    /// - Parameters:
    ///   - token: The CSRF token to validate
    ///   - clientId: Expected client ID
    ///   - redirectUri: Expected redirect URI
    /// - Returns: Validation result
    /// - Throws: `OAuthStorageError` on database errors
    public func validateCSRFToken(
        token: String,
        clientId: String,
        redirectUri: String
    ) throws -> CSRFValidationResult {
        try validateCSRFToken(token: token, clientId: clientId, redirectUri: redirectUri, now: Date())
    }

    /// Validates a CSRF token, judging its expiry at `now`.
    public func validateCSRFToken(
        token: String,
        clientId: String,
        redirectUri: String,
        now: Date
    ) throws -> CSRFValidationResult {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = """
            SELECT client_id, redirect_uri, expires_at, consumed
            FROM csrf_tokens
            WHERE token = ?
        """

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_text(stmt, 1, token, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return CSRFValidationResult(isValid: false, error: "Token not found")
        }

        let storedClientId = String(cString: sqlite3_column_text(stmt, 0))
        let storedRedirectUri = String(cString: sqlite3_column_text(stmt, 1))
        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
        let consumed = sqlite3_column_int(stmt, 3) != 0

        // Check if already consumed
        if consumed {
            return CSRFValidationResult(isValid: false, error: "Token already used")
        }

        // Check expiration
        if now >= expiresAt {
            return CSRFValidationResult(isValid: false, error: "Token expired")
        }

        // Check client_id matches
        if storedClientId != clientId {
            return CSRFValidationResult(isValid: false, error: "Client ID mismatch")
        }

        // Check redirect_uri matches
        if storedRedirectUri != redirectUri {
            return CSRFValidationResult(isValid: false, error: "Redirect URI mismatch")
        }

        // Mark token as consumed (single-use)
        try execute(
            "UPDATE csrf_tokens SET consumed = 1 WHERE token = ?",
            parameters: [token]
        )

        return CSRFValidationResult(isValid: true)
    }

    /// Removes expired CSRF tokens
    ///
    /// - Returns: Number of tokens removed
    @discardableResult
    public func cleanupExpiredCSRFTokens() throws -> Int {
        let now = Date().timeIntervalSince1970

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        // Count before deletion
        let countSql = "SELECT COUNT(*) FROM csrf_tokens WHERE expires_at < ?"
        guard sqlite3_prepare_v2(db, countSql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_double(stmt, 1, now)

        var count = 0
        if try stepReturnsRow(stmt) {
            count = Int(sqlite3_column_int(stmt, 0))
        }

        // Delete expired tokens
        try execute("DELETE FROM csrf_tokens WHERE expires_at < ?", parameters: [now])

        return count
    }

    // MARK: - Access Token Operations

    /// Saves an access token (stores hash only)
    public func saveAccessToken(
        token: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        audience: URL? = nil,
        keyThumbprint: String? = nil,
        certificateThumbprint: String? = nil,
        subject: String? = nil,
        grantId: String? = nil
    ) throws {
        try saveAccessToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt, audience: audience,
            keyThumbprint: keyThumbprint, certificateThumbprint: certificateThumbprint,
            subject: subject, grantId: grantId, issuedAt: Date())
    }

    /// Saves an access token stamped as issued at `issuedAt`, the clock ``OAuthServer`` is judged by.
    public func saveAccessToken(
        token: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        audience: URL?,
        keyThumbprint: String?,
        certificateThumbprint: String?,
        subject: String?,
        grantId: String?,
        issuedAt: Date
    ) throws {
        let tokenHash = hashToken(token)

        try execute("""
            INSERT OR REPLACE INTO access_tokens
            (token_hash, client_id, scope, expires_at, created_at, revoked, audience,
             key_thumbprint, certificate_thumbprint, subject, grant_id)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
        """, parameters: [
            tokenHash,
            clientId,
            scope as Any,
            expiresAt.timeIntervalSince1970,
            issuedAt.timeIntervalSince1970,
            audience?.absoluteString as Any,
            keyThumbprint as Any,
            certificateThumbprint as Any,
            subject as Any,
            grantId as Any
        ])
    }

    /// Validates an access token
    public func validateAccessToken(token: String) throws -> TokenValidationResult {
        try validateAccessToken(token: token, now: Date())
    }

    /// Whether a token may be honoured at `now`, the clock ``OAuthServer`` is judged by.
    public func validateAccessToken(token: String, now: Date) throws -> TokenValidationResult {
        let tokenHash = hashToken(token)

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = """
            SELECT client_id, scope, expires_at, revoked, audience, key_thumbprint,
                   certificate_thumbprint, subject
            FROM access_tokens
            WHERE token_hash = ?
        """

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_text(stmt, 1, tokenHash, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return .invalid(reason: "Token not found")
        }

        let clientId = String(cString: sqlite3_column_text(stmt, 0))
        let scope = sqlite3_column_text(stmt, 1).map { String(cString: $0) }
        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
        let revoked = sqlite3_column_int(stmt, 3) != 0
        // A token stored before audiences existed has NULL here, which reads as "bound to
        // nothing" — the honest answer, since it never was.
        let audience = sqlite3_column_text(stmt, 4)
            .map { String(cString: $0) }
            .flatMap { URL(string: $0) }

        if revoked {
            return .invalid(reason: "Token revoked")
        }

        if now >= expiresAt {
            return .invalid(reason: "Token expired")
        }

        let thumbprint = sqlite3_column_text(stmt, 5).map { String(cString: $0) }
        let certificate = sqlite3_column_text(stmt, 6).map { String(cString: $0) }
        let subject = sqlite3_column_text(stmt, 7).map { String(cString: $0) }
        return .valid(TokenValidationResult.ValidatedToken(
            clientId: clientId, scope: scope, audience: audience,
            keyThumbprint: thumbprint, certificateThumbprint: certificate, subject: subject))
    }

    /// Everything RFC 7662 reports about an access token.
    ///
    /// Separate from ``validateAccessToken(token:)`` rather than an extension of it. That
    /// method answers "may this request proceed" and returns an enum whose shape is already a
    /// published contract — widening it again for `exp` and `iat` would be a second source
    /// break in consecutive releases for callers who do not introspect at all.
    ///
    /// Returns `IntrospectionResult.inactive` for a token that is expired, revoked or
    /// unknown, and the three are indistinguishable to the caller on purpose: RFC 7662 §2.2
    /// requires that an inactive response say nothing else, because a caller holding a dead
    /// token has proven nothing and a response carrying claims is an oracle.
    ///
    /// - Parameter token: The token to describe.
    /// - Returns: The introspection response to send.
    /// - Throws: `OAuthStorageError` if the database cannot be read.
    public func introspectAccessToken(token: String) throws -> IntrospectionResult {
        try introspectAccessToken(token: token, now: Date())
    }

    /// Introspects a token, judging whether it is live at `now`.
    public func introspectAccessToken(token: String, now: Date) throws -> IntrospectionResult {
        let tokenHash = hashToken(token)

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = """
            SELECT client_id, scope, expires_at, revoked, audience, created_at, subject, key_thumbprint
            FROM access_tokens
            WHERE token_hash = ?
        """

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, tokenHash, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return .inactive
        }

        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
        let revoked = sqlite3_column_int(stmt, 3) != 0
        guard !revoked, now < expiresAt else {
            return .inactive
        }

        let clientId = String(cString: sqlite3_column_text(stmt, 0))
        let scope = sqlite3_column_text(stmt, 1).map { String(cString: $0) }
        let audience = sqlite3_column_text(stmt, 4).map { String(cString: $0) }
        let issuedAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 5))
        let subject = sqlite3_column_text(stmt, 6).map { String(cString: $0) }
        let boundTo = sqlite3_column_text(stmt, 7).map { String(cString: $0) }

        // No `iss` here: storage does not know which issuer it serves. `OAuthServer` adds it.
        return IntrospectionResult(
            active: true,
            scope: scope,
            clientId: clientId,
            subject: subject,
            audience: audience.map { [$0] },
            expiry: expiresAt,
            issuedAt: issuedAt,
            confirmation: boundTo.map { IntrospectionResult.Confirmation(keyThumbprint: $0) },
            tokenType: boundTo == nil ? nil : "DPoP")
    }

    /// Stores a device code and the short code the user will type — RFC 8628.
    ///
    /// The device code is hashed, like every other credential here: it is a bearer credential
    /// until redeemed, so a database read must not yield something redeemable.
    ///
    /// The user code is stored as the SHA-256 of its canonical form (schema 10) and looked up
    /// by that digest. It was stored in the clear before, on the argument that it is short-lived
    /// and useless without the device code; both are true, and neither stops a database read
    /// from yielding a code someone could type into the approval page, nor makes the lookup's
    /// timing independent of how much of a live code an input matched.
    ///
    /// - Parameters:
    ///   - deviceCode: The device's credential. Stored hashed.
    ///   - userCode: The code the user will type. Stored hashed, in canonical form.
    ///   - clientId: The client the codes belong to.
    ///   - scope: What it asked for.
    ///   - expiresAt: When both codes stop working.
    ///   - interval: The polling interval the device was told, in seconds — the floor below
    ///     which a poll is answered `slow_down`.
    ///   - now: When the codes were issued.
    public func saveDeviceCode(
        deviceCode: String,
        userCode: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        interval: TimeInterval = 5,
        now: Date = Date()
    ) throws {
        try execute("""
            INSERT INTO device_codes
            (device_code_hash, user_code, client_id, scope, subject, approved, redeemed,
             expires_at, created_at, denied, last_polled_at, poll_interval)
            VALUES (?, ?, ?, ?, NULL, 0, 0, ?, ?, 0, NULL, ?)
        """, parameters: [
            hashToken(deviceCode),
            Self.userCodeDigest(userCode),
            clientId,
            scope as Any,
            expiresAt.timeIntervalSince1970,
            now.timeIntervalSince1970,
            interval
        ])
    }

    /// Marks the user code approved, recording who approved it.
    ///
    /// Only a code nobody has answered yet: an approved or denied code is not approved again,
    /// so a second user cannot rewrite whose session the device is about to collect.
    ///
    /// - Parameters:
    ///   - userCode: What the user typed, in any case and with or without punctuation.
    ///   - subject: Who approved it.
    ///   - now: The time to judge expiry by.
    /// - Returns: `false` if no live, unanswered code matches — which is what an unknown or
    ///   stale code looks like, and is not distinguished from it on purpose. The approval page
    ///   would otherwise be an oracle for guessing codes that are short by design.
    public func approveDeviceCode(
        userCode: String, subject: String, now: Date = Date()
    ) throws -> Bool {
        try execute("""
            UPDATE device_codes SET approved = 1, subject = ?
            WHERE user_code = ? AND approved = 0 AND denied = 0 AND redeemed = 0
              AND expires_at > ?
        """, parameters: [subject, Self.userCodeDigest(userCode), now.timeIntervalSince1970])
        return sqlite3_changes(db) > 0
    }

    /// Marks the user code denied — the user refused, RFC 8628 §3.5 `access_denied`.
    ///
    /// - Parameters:
    ///   - userCode: What the user typed.
    ///   - subject: Who refused.
    ///   - now: The time to judge expiry by.
    /// - Returns: `false` if no live, unanswered code matches.
    public func denyDeviceCode(
        userCode: String, subject: String, now: Date = Date()
    ) throws -> Bool {
        try execute("""
            UPDATE device_codes SET denied = 1, subject = ?
            WHERE user_code = ? AND approved = 0 AND denied = 0 AND redeemed = 0
              AND expires_at > ?
        """, parameters: [subject, Self.userCodeDigest(userCode), now.timeIntervalSince1970])
        return sqlite3_changes(db) > 0
    }

    /// The client and scope behind a live, unanswered user code — what a verification page
    /// shows so the user can tell whether it is their own device asking (RFC 8628 §5.4).
    ///
    /// - Parameters:
    ///   - userCode: What the user typed.
    ///   - now: The time to judge expiry by.
    /// - Returns: The client id and scope, or `nil` for a code that is unknown, expired or
    ///   already answered — one answer for all three.
    public func pendingDeviceCode(
        userCode: String, now: Date = Date()
    ) throws -> (clientId: String, scope: String?)? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = """
            SELECT client_id, scope FROM device_codes
            WHERE user_code = ? AND approved = 0 AND denied = 0 AND redeemed = 0
              AND expires_at > ?
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, Self.userCodeDigest(userCode), -1, SQLITE_TRANSIENT)
        sqlite3_bind_double(stmt, 2, now.timeIntervalSince1970)
        guard try stepReturnsRow(stmt),
              let client = sqlite3_column_text(stmt, 0) else { return nil }
        return (String(cString: client), sqlite3_column_text(stmt, 1).map { String(cString: $0) })
    }

    /// Records a poll of a pending device code, and says whether it came too soon —
    /// RFC 8628 §3.5 `slow_down`.
    ///
    /// A poll sooner than the code's interval after the last one widens that interval by five
    /// seconds, "for this and all subsequent requests" (§3.5), and is reported as too soon.
    /// Either way the poll becomes the last one, so a device that keeps hammering keeps being
    /// told — at a widening interval.
    ///
    /// - Parameters:
    ///   - deviceCode: The code being polled with.
    ///   - now: When the poll arrived.
    /// - Returns: `true` when the device should be told `slow_down`.
    public func pacePendingPoll(deviceCode: String, now: Date = Date()) throws -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = "SELECT last_polled_at, poll_interval FROM device_codes WHERE device_code_hash = ?"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        let key = hashToken(deviceCode)
        sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT)
        guard try stepReturnsRow(stmt) else { return false }

        let lastPolled: Date? = sqlite3_column_type(stmt, 0) == SQLITE_NULL
            ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 0))
        let stored = sqlite3_column_type(stmt, 1) == SQLITE_NULL
            ? Self.defaultPollInterval : sqlite3_column_double(stmt, 1)
        let interval = stored.isFinite && stored > 0 ? stored : Self.defaultPollInterval

        let tooSoon = lastPolled.map { now.timeIntervalSince($0) < interval } ?? false
        let next = tooSoon ? interval + Self.slowDownIncrement : interval
        try execute(
            "UPDATE device_codes SET last_polled_at = ?, poll_interval = ? WHERE device_code_hash = ?",
            parameters: [now.timeIntervalSince1970, next, key])
        return tooSoon
    }

    /// RFC 8628 §3.2's default interval, used for a code stored before schema 10 recorded one.
    private static let defaultPollInterval: TimeInterval = 5

    /// What `slow_down` adds to the interval — RFC 8628 §3.5 names five seconds.
    private static let slowDownIncrement: TimeInterval = 5

    /// What a device code currently is, for a client redeeming it.
    ///
    /// - Parameters:
    ///   - deviceCode: The code being redeemed.
    ///   - clientId: The client redeeming it.
    ///   - now: The time to judge expiry by.
    public func deviceCodeState(
        deviceCode: String, clientId: String, now: Date = Date()
    ) throws -> DeviceCodeState {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = """
            SELECT client_id, scope, subject, approved, redeemed, expires_at, denied
            FROM device_codes WHERE device_code_hash = ?
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, hashToken(deviceCode), -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else { return .unknown }

        let owner = String(cString: sqlite3_column_text(stmt, 0))
        let scope = sqlite3_column_text(stmt, 1).map { String(cString: $0) }
        let subject = sqlite3_column_text(stmt, 2).map { String(cString: $0) }
        let approved = sqlite3_column_int(stmt, 3) != 0
        let redeemed = sqlite3_column_int(stmt, 4) != 0
        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 5))
        let denied = sqlite3_column_int(stmt, 6) != 0

        // The client check comes before everything else. A device code seen in transit is
        // otherwise redeemable by anyone who can name a client id, and client ids are public
        // by design.
        guard owner == clientId else { return .unknown }
        guard !redeemed else { return .alreadyRedeemed }
        guard now < expiresAt else { return .expired }
        guard !denied else { return .denied }
        return approved ? .approved(scope: scope, subject: subject) : .pending
    }

    /// Marks a device code redeemed, so it cannot be used again.
    ///
    /// A conditional write, so it succeeds once: of two polls racing on one approved code,
    /// both may read it as approved, and only the one whose write changed the row may issue.
    ///
    /// - Returns: `true` if this call spent the code; `false` if it was already spent.
    @discardableResult
    public func markDeviceCodeRedeemed(deviceCode: String) throws -> Bool {
        try execute(
            "UPDATE device_codes SET redeemed = 1 WHERE device_code_hash = ? AND redeemed = 0",
            parameters: [hashToken(deviceCode)])
        return sqlite3_changes(db) > 0
    }

    /// Stores a pushed authorization request — RFC 9126 §2.
    ///
    /// The reference is hashed, like every other credential here. It travels through a
    /// browser, so a database read must not yield something usable.
    public func savePushedRequest(
        requestURI: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        expiresAt: Date
    ) throws {
        try savePushedRequest(
            requestURI: requestURI, clientId: clientId, redirectUri: redirectUri, scope: scope,
            state: state, codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod,
            dpopJkt: nil, expiresAt: expiresAt)
    }

    /// Stores a pushed request naming a DPoP key — RFC 9449 section 10.1.
    public func savePushedRequest(
        requestURI: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        dpopJkt: String?,
        expiresAt: Date
    ) throws {
        try execute("""
            INSERT INTO pushed_requests
            (request_uri_hash, client_id, redirect_uri, scope, state, code_challenge,
             code_challenge_method, consumed, expires_at, created_at, dpop_jkt)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        """, parameters: [
            hashToken(requestURI), clientId, redirectUri, scope as Any, state as Any,
            codeChallenge as Any, codeChallengeMethod as Any,
            expiresAt.timeIntervalSince1970, Date().timeIntervalSince1970, dpopJkt as Any
        ])
    }

    /// Consumes a pushed request, returning what was pushed.
    ///
    /// Single-use: the row is marked spent in the same step that reads it, so two concurrent
    /// authorization requests cannot both succeed on one reference.
    ///
    /// - Returns: `nil` when no live, unspent request matches this client. Unknown, expired,
    ///   spent and belonging-to-someone-else are one answer, because distinguishing them lets a
    ///   caller probe which references exist.
    public func consumePushedRequest(
        requestURI: String, clientId: String
    ) throws -> PushedAuthorizationRequest? {
        try consumePushedRequest(requestURI: requestURI, clientId: clientId, now: Date())
    }

    /// Spends a pushed request, judging its expiry at `now`.
    public func consumePushedRequest(
        requestURI: String, clientId: String, now: Date
    ) throws -> PushedAuthorizationRequest? {
        let hash = hashToken(requestURI)

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = """
            SELECT redirect_uri, scope, state, code_challenge, code_challenge_method, dpop_jkt
            FROM pushed_requests
            WHERE request_uri_hash = ? AND client_id = ? AND consumed = 0 AND expires_at > ?
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, hash, -1, SQLITE_TRANSIENT)
        sqlite3_bind_text(stmt, 2, clientId, -1, SQLITE_TRANSIENT)
        sqlite3_bind_double(stmt, 3, now.timeIntervalSince1970)

        guard try stepReturnsRow(stmt) else { return nil }

        let request = PushedAuthorizationRequest(
            redirectUri: String(cString: sqlite3_column_text(stmt, 0)),
            scope: sqlite3_column_text(stmt, 1).map { String(cString: $0) },
            state: sqlite3_column_text(stmt, 2).map { String(cString: $0) },
            codeChallenge: sqlite3_column_text(stmt, 3).map { String(cString: $0) },
            codeChallengeMethod: sqlite3_column_text(stmt, 4).map { String(cString: $0) },
            dpopJkt: sqlite3_column_text(stmt, 5).map { String(cString: $0) })

        try execute(
            "UPDATE pushed_requests SET consumed = 1 WHERE request_uri_hash = ?",
            parameters: [hash])

        return request
    }

    /// Records a proof identifier, refusing one already seen — RFC 9449 §11.1.
    ///
    /// This is the whole of replay protection, and it is the half the proof type cannot do:
    /// verifying a signature says the holder of a key made this proof, and says nothing about
    /// whether they made it a moment ago or an hour ago and it has been in a log since.
    ///
    /// The insert is what decides, not a preceding read. `INSERT` on a primary key either
    /// succeeds or violates the constraint, atomically — a check-then-insert would let two
    /// concurrent requests both find the identifier absent and both proceed, which is exactly
    /// the replay this exists to stop.
    ///
    /// - Parameters:
    ///   - identifier: The proof's `jti`.
    ///   - expiresAt: When the record may be swept — no earlier than the proof stops being
    ///     fresh, or the window re-opens.
    /// - Returns: `true` if this identifier had not been seen.
    public func claimProofIdentifier(_ identifier: String, expiresAt: Date) throws -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = "INSERT OR IGNORE INTO dpop_proofs (jti, expires_at) VALUES (?, ?)"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, identifier, -1, SQLITE_TRANSIENT)
        sqlite3_bind_double(stmt, 2, expiresAt.timeIntervalSince1970)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw storageFailure(db, "Failed to record the proof identifier")
        }
        return sqlite3_changes(db) > 0
    }

    /// As ``claimProofIdentifier(_:expiresAt:)``, for a table that holds at most `maximumTracked`.
    ///
    /// An identifier already held is a replay, answered `false` whatever the row count. A new one
    /// at the cap throws `OAuthError.temporarilyUnavailable`. The count and the insert run
    /// in this actor with no suspension between them, so concurrent callers cannot slip past the
    /// cap. A second process on the same file makes the cap approximate.
    public func claimProofIdentifier(
        _ identifier: String, expiresAt: Date, maximumTracked: Int
    ) throws -> Bool {
        var probe: OpaquePointer?
        defer { sqlite3_finalize(probe) }
        guard sqlite3_prepare_v2(db, "SELECT 1 FROM dpop_proofs WHERE jti = ?", -1, &probe, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(probe, 1, identifier, -1, SQLITE_TRANSIENT)
        if try stepReturnsRow(probe) { return false }

        var counter: OpaquePointer?
        defer { sqlite3_finalize(counter) }
        guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM dpop_proofs", -1, &counter, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        guard try stepReturnsRow(counter) else {
            throw OAuthStorageError.databaseError("Failed to count the proof identifiers")
        }
        guard Int(sqlite3_column_int64(counter, 0)) < maximumTracked else {
            throw OAuthError.temporarilyUnavailable(
                "The replay table for DPoP proofs is full. Try again shortly.")
        }
        return try claimProofIdentifier(identifier, expiresAt: expiresAt)
    }

    /// Removes proof identifiers that can no longer be replayed.
    ///
    /// - Returns: How many were removed.
    public func sweepExpiredProofIdentifiers() throws -> Int {
        try sweepExpiredProofIdentifiers(now: Date())
    }

    /// Removes proof identifiers whose window has passed as of `now`.
    ///
    /// - Parameter now: The time to judge expiry by, injectable so a test need not wait.
    /// - Returns: How many were removed.
    @discardableResult
    public func sweepExpiredProofIdentifiers(now: Date) throws -> Int {
        try execute(
            "DELETE FROM dpop_proofs WHERE expires_at <= ?",
            parameters: [now.timeIntervalSince1970])
        return Int(sqlite3_changes(db))
    }

    /// Revokes an access token
    public func revokeAccessToken(token: String) throws {
        let tokenHash = hashToken(token)
        try execute(
            "UPDATE access_tokens SET revoked = 1 WHERE token_hash = ?",
            parameters: [tokenHash]
        )
    }

    /// Revokes all tokens for a client
    public func revokeAllTokensForClient(clientId: String) throws {
        try execute(
            "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?",
            parameters: [clientId]
        )
        try execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?",
            parameters: [clientId]
        )
    }

    /// Ends everything one user holds. See ``OAuthProviderStorage/revokeAllTokens(forSubject:)``.
    ///
    /// Four `UPDATE`s, each naming the live state it ends, so the changes counted are the
    /// credentials that were live and are not now. Rows with a `NULL` subject never match `=`.
    @discardableResult
    public func revokeAllTokens(forSubject subject: String) throws -> Int {
        let statements = [
            "UPDATE access_tokens SET revoked = 1 WHERE subject = ? AND revoked = 0",
            "UPDATE refresh_tokens SET revoked = 1 WHERE subject = ? AND revoked = 0 AND rotated_at IS NULL",
            "UPDATE authorization_codes SET consumed = 1 WHERE subject = ? AND consumed = 0",
            """
            UPDATE device_codes SET redeemed = 1
            WHERE subject = ? AND approved = 1 AND denied = 0 AND redeemed = 0
            """
        ]
        var changed = 0
        for sql in statements {
            try execute(sql, parameters: [subject])
            changed += Int(sqlite3_changes(db))
        }
        return changed
    }

    /// Checks if the raw token value exists in the database. Internal: a test's check that only digests are stored.
    /// Should always return false since we only store hashes
    func containsRawToken(_ token: String) throws -> Bool {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        // Check if the raw token exists as a hash (it shouldn't)
        let sql = "SELECT COUNT(*) FROM access_tokens WHERE token_hash = ?"

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        // Bind the raw token, not its hash
        sqlite3_bind_text(stmt, 1, token, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return false
        }

        return sqlite3_column_int(stmt, 0) > 0
    }

    // MARK: - Refresh Token Operations

    /// Saves a refresh token (stores hash only)
    public func saveRefreshToken(
        token: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        subject: String? = nil,
        grantId: String? = nil
    ) throws {
        try saveRefreshToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt,
            subject: subject, grantId: grantId, issuedAt: Date())
    }

    /// Saves a refresh token stamped as issued at `issuedAt`, the clock ``OAuthServer`` is judged by.
    public func saveRefreshToken(
        token: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        subject: String?,
        grantId: String?,
        issuedAt: Date
    ) throws {
        try saveRefreshToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt,
            subject: subject, grantId: grantId, issuedAt: issuedAt, keyThumbprint: nil)
    }

    /// Saves a refresh token bound to a DPoP key. See
    /// ``OAuthProviderStorage/saveRefreshToken(token:clientId:scope:expiresAt:subject:grantId:issuedAt:keyThumbprint:)``.
    public func saveRefreshToken(
        token: String,
        clientId: String,
        scope: String?,
        expiresAt: Date,
        subject: String?,
        grantId: String?,
        issuedAt: Date,
        keyThumbprint: String?
    ) throws {
        let tokenHash = hashToken(token)

        try execute("""
            INSERT OR REPLACE INTO refresh_tokens
            (token_hash, client_id, scope, expires_at, created_at, revoked, subject, grant_id, key_thumbprint)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
        """, parameters: [
            tokenHash,
            clientId,
            scope as Any,
            expiresAt.timeIntervalSince1970,
            issuedAt.timeIntervalSince1970,
            subject as Any,
            grantId as Any,
            keyThumbprint as Any
        ])
    }

    /// This store records the binding on a refresh token and returns it.
    public var supportsDPoPBinding: Bool { true }

    /// This store keeps `dpop_jkt` on codes and pushed requests.
    public var supportsCodeBinding: Bool { true }

    /// Gets refresh token info if valid
    public func getRefreshTokenInfo(token: String) throws -> RefreshTokenInfo? {
        try getRefreshTokenInfo(token: token, now: Date())
    }

    /// A live refresh token's details, judging its expiry at `now`.
    public func getRefreshTokenInfo(token: String, now: Date) throws -> RefreshTokenInfo? {
        let tokenHash = hashToken(token)

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = """
            SELECT client_id, scope, expires_at, revoked, subject, grant_id, rotated_at, key_thumbprint
            FROM refresh_tokens
            WHERE token_hash = ?
        """

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_text(stmt, 1, tokenHash, -1, SQLITE_TRANSIENT)

        guard try stepReturnsRow(stmt) else {
            return nil
        }

        let clientId = String(cString: sqlite3_column_text(stmt, 0))
        let scope = sqlite3_column_text(stmt, 1).map { String(cString: $0) }
        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
        let revoked = sqlite3_column_int(stmt, 3) != 0
        // Rotated out (schema 11): replaced by a newer token, so no longer good for a refresh.
        let rotatedOut = sqlite3_column_type(stmt, 6) != SQLITE_NULL

        if revoked || rotatedOut || now >= expiresAt {
            return nil
        }

        let subject = sqlite3_column_text(stmt, 4).map { String(cString: $0) }
        let grantId = sqlite3_column_text(stmt, 5).map { String(cString: $0) }
        let keyThumbprint = sqlite3_column_text(stmt, 7).map { String(cString: $0) }
        return RefreshTokenInfo(
            clientId: clientId, scope: scope, expiresAt: expiresAt, subject: subject, grantId: grantId,
            keyThumbprint: keyThumbprint)
    }

    /// Spends a live refresh token for rotation, once. See
    /// ``OAuthProviderStorage/claimRefreshToken(token:clientId:defaultGrantId:now:)``.
    ///
    /// The `UPDATE` is what decides, not a read before it: it succeeds for exactly one caller
    /// because it names the unspent state in its `WHERE`. A replay is then told from an unknown
    /// token by reading the row the `UPDATE` declined.
    public func claimRefreshToken(
        token: String, clientId: String, defaultGrantId: String, now: Date
    ) throws -> RefreshTokenClaim {
        let tokenHash = hashToken(token)
        try execute("""
            UPDATE refresh_tokens SET rotated_at = ?, grant_id = COALESCE(grant_id, ?)
            WHERE token_hash = ? AND client_id = ? AND rotated_at IS NULL AND revoked = 0
              AND expires_at > ?
        """, parameters: [
            now.timeIntervalSince1970, defaultGrantId, tokenHash, clientId, now.timeIntervalSince1970
        ])
        let claimed = sqlite3_changes(db) > 0

        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = """
            SELECT client_id, scope, expires_at, subject, grant_id, rotated_at, key_thumbprint
            FROM refresh_tokens WHERE token_hash = ?
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, tokenHash, -1, SQLITE_TRANSIENT)
        guard try stepReturnsRow(stmt),
              let owner = sqlite3_column_text(stmt, 0).map({ String(cString: $0) }),
              owner == clientId else {
            return .unusable
        }
        let grantId = sqlite3_column_text(stmt, 4).map { String(cString: $0) }
        if claimed {
            return .claimed(RefreshTokenInfo(
                clientId: owner,
                scope: sqlite3_column_text(stmt, 1).map { String(cString: $0) },
                expiresAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2)),
                subject: sqlite3_column_text(stmt, 3).map { String(cString: $0) },
                grantId: grantId,
                keyThumbprint: sqlite3_column_text(stmt, 6).map { String(cString: $0) }))
        }
        // Declined: spent already (a replay, and it has a grant, because claiming gives one),
        // or revoked, or expired, which are not.
        guard sqlite3_column_type(stmt, 5) != SQLITE_NULL, let grantId else { return .unusable }
        return .replayed(grantId: grantId)
    }

    /// Rotates a refresh token and answers a retry inside the grace period. See
    /// ``OAuthProviderStorage/rotateRefreshToken(token:clientId:defaultGrantId:successor:gracePeriod:now:)``.
    ///
    /// One transaction: reading the spent token, spending the successor it supersedes, and
    /// saving the new one succeed or fail together. The actor already keeps two callers from
    /// interleaving; the transaction is for a crash part-way.
    public func rotateRefreshToken(
        token: String, clientId: String, defaultGrantId: String, successor: String,
        gracePeriod: TimeInterval, now: Date
    ) throws -> RefreshTokenClaim {
        let tokenHash = hashToken(token)
        let successorHash = hashToken(successor)
        let at = now.timeIntervalSince1970

        try execute("BEGIN IMMEDIATE")
        do {
            let claim = try rotateInTransaction(
                tokenHash: tokenHash, clientId: clientId, defaultGrantId: defaultGrantId,
                successor: successor, successorHash: successorHash, gracePeriod: gracePeriod, at: at)
            try execute("COMMIT")
            return claim
        } catch let failure {
            do {
                try execute("ROLLBACK")
            } catch {
                throw OAuthStorageError.databaseError(
                    "Rotating a refresh token failed (\(failure)) and the rollback failed too (\(error)).")
            }
            throw failure
        }
    }

    private struct RefreshRow {
        var clientId: String
        var scope: String?
        var expiresAt: Double
        var revoked: Bool
        var subject: String?
        var grantId: String?
        var rotatedAt: Double?
        var replacedBy: String?
        var keyThumbprint: String?

        var info: RefreshTokenInfo {
            RefreshTokenInfo(
                clientId: clientId, scope: scope, expiresAt: Date(timeIntervalSince1970: expiresAt),
                subject: subject, grantId: grantId, keyThumbprint: keyThumbprint)
        }
    }

    private func refreshRow(hash: String) throws -> RefreshRow? {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        let sql = """
            SELECT client_id, scope, expires_at, revoked, subject, grant_id, rotated_at, replaced_by,
                   key_thumbprint
            FROM refresh_tokens WHERE token_hash = ?
        """
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        sqlite3_bind_text(stmt, 1, hash, -1, SQLITE_TRANSIENT)
        guard try stepReturnsRow(stmt),
              let owner = sqlite3_column_text(stmt, 0).map({ String(cString: $0) }) else { return nil }
        return RefreshRow(
            clientId: owner,
            scope: sqlite3_column_text(stmt, 1).map { String(cString: $0) },
            expiresAt: sqlite3_column_double(stmt, 2),
            revoked: sqlite3_column_int(stmt, 3) != 0,
            subject: sqlite3_column_text(stmt, 4).map { String(cString: $0) },
            grantId: sqlite3_column_text(stmt, 5).map { String(cString: $0) },
            rotatedAt: sqlite3_column_type(stmt, 6) == SQLITE_NULL ? nil : sqlite3_column_double(stmt, 6),
            replacedBy: sqlite3_column_text(stmt, 7).map { String(cString: $0) },
            keyThumbprint: sqlite3_column_text(stmt, 8).map { String(cString: $0) })
    }

    private func rotateInTransaction(
        tokenHash: String, clientId: String, defaultGrantId: String, successor: String,
        successorHash: String, gracePeriod: TimeInterval, at: Double
    ) throws -> RefreshTokenClaim {
        guard let row = try refreshRow(hash: tokenHash), row.clientId == clientId else {
            return .unusable
        }

        if let spentAt = row.rotatedAt {
            // Spent already. Claiming always leaves a grant, so there is one.
            guard let grantId = row.grantId else { return .unusable }
            guard gracePeriod > 0, !row.revoked, at < row.expiresAt, at - spentAt <= gracePeriod,
                  let previousHash = row.replacedBy,
                  let previous = try refreshRow(hash: previousHash),
                  !previous.revoked, previous.rotatedAt == nil else {
                return .replayed(grantId: grantId)
            }
            // The successor nobody received is spent, and cannot itself be regranted: its own
            // `replaced_by` is cleared, so presenting it reads as a plain replay.
            try execute(
                "UPDATE refresh_tokens SET rotated_at = ?, replaced_by = NULL WHERE token_hash = ?",
                parameters: [at, previousHash])
            try execute(
                "UPDATE refresh_tokens SET replaced_by = ? WHERE token_hash = ?",
                parameters: [successorHash, tokenHash])
            try saveRefreshToken(
                token: successor, clientId: row.clientId, scope: row.scope,
                expiresAt: Date(timeIntervalSince1970: row.expiresAt), subject: row.subject,
                grantId: grantId, issuedAt: Date(timeIntervalSince1970: at),
                keyThumbprint: row.keyThumbprint)
            return .regranted(row.info)
        }

        guard !row.revoked, at < row.expiresAt else { return .unusable }
        let grantId = row.grantId ?? defaultGrantId
        try execute("""
            UPDATE refresh_tokens SET rotated_at = ?, grant_id = ?, replaced_by = ?
            WHERE token_hash = ?
        """, parameters: [at, grantId, successorHash, tokenHash])
        try saveRefreshToken(
            token: successor, clientId: row.clientId, scope: row.scope,
            expiresAt: Date(timeIntervalSince1970: row.expiresAt), subject: row.subject,
            grantId: grantId, issuedAt: Date(timeIntervalSince1970: at),
            keyThumbprint: row.keyThumbprint)
        var claimed = row.info
        claimed = RefreshTokenInfo(
            clientId: claimed.clientId, scope: claimed.scope, expiresAt: claimed.expiresAt,
            subject: claimed.subject, grantId: grantId, keyThumbprint: claimed.keyThumbprint)
        return .claimed(claimed)
    }

    /// Revokes a refresh token on behalf of its client, with the rest of its grant.
    /// See ``OAuthProviderStorage/revokeRefreshToken(token:clientId:)``.
    @discardableResult
    public func revokeRefreshToken(token: String, clientId: String) throws -> Int {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(
            db, "SELECT client_id, grant_id FROM refresh_tokens WHERE token_hash = ?",
            -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }
        let tokenHash = hashToken(token)
        sqlite3_bind_text(stmt, 1, tokenHash, -1, SQLITE_TRANSIENT)
        guard try stepReturnsRow(stmt),
              let owner = sqlite3_column_text(stmt, 0).map({ String(cString: $0) }),
              owner == clientId else {
            return 0
        }
        let grantId = sqlite3_column_text(stmt, 1).map { String(cString: $0) }

        try execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0 AND rotated_at IS NULL",
            parameters: [tokenHash])
        let changed = Int(sqlite3_changes(db))
        guard let grantId else { return changed }
        return changed + (try revokeGrant(grantId: grantId))
    }

    /// Revokes every access and refresh token issued under one grant.
    /// See ``OAuthProviderStorage/revokeGrant(grantId:)``.
    @discardableResult
    public func revokeGrant(grantId: String) throws -> Int {
        var changed = 0
        for table in ["access_tokens", "refresh_tokens"] {
            // A refresh token already rotated out is dead and stays as it is: it is the
            // evidence that tells a later replay from an unknown token.
            let live = table == "refresh_tokens" ? " AND rotated_at IS NULL" : ""
            try execute(
                "UPDATE \(table) SET revoked = 1 WHERE grant_id = ? AND revoked = 0\(live)",
                parameters: [grantId])
            changed += Int(sqlite3_changes(db))
        }
        return changed
    }

    /// Revokes a refresh token
    public func revokeRefreshToken(token: String) throws {
        let tokenHash = hashToken(token)
        try execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
            parameters: [tokenHash]
        )
    }

    // MARK: - Cleanup

    /// Removes expired tokens and codes
    /// - Returns: Number of records removed
    @discardableResult
    public func cleanupExpiredTokens() throws -> Int {
        let now = Date().timeIntervalSince1970
        var removed = 0

        // Count before deletion
        let accessCount = try countExpired(
            table: "access_tokens",
            expiresColumn: "expires_at",
            threshold: now
        )
        let refreshCount = try countExpired(
            table: "refresh_tokens",
            expiresColumn: "expires_at",
            threshold: now
        )
        let codeCount = try countExpired(
            table: "authorization_codes",
            expiresColumn: "expires_at",
            threshold: now
        )

        // Delete expired records
        try execute(
            "DELETE FROM access_tokens WHERE expires_at < ?",
            parameters: [now]
        )
        try execute(
            "DELETE FROM refresh_tokens WHERE expires_at < ?",
            parameters: [now]
        )
        try execute(
            "DELETE FROM authorization_codes WHERE expires_at < ?",
            parameters: [now]
        )

        removed = accessCount + refreshCount + codeCount
        return removed
    }

    private func countExpired(table: String, expiresColumn: String, threshold: Double) throws -> Int {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        let sql = "SELECT COUNT(*) FROM \(table) WHERE \(expiresColumn) < ?"

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare statement")
        }

        sqlite3_bind_double(stmt, 1, threshold)

        guard try stepReturnsRow(stmt) else {
            return 0
        }

        return Int(sqlite3_column_int(stmt, 0))
    }

    // MARK: - Private Helpers

    private func execute(_ sql: String, parameters: [Any] = []) throws {
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }

        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw storageFailure(db, "Failed to prepare")
        }

        for (index, param) in parameters.enumerated() {
            let position = Int32(index + 1)

            switch param {
            case let value as String:
                sqlite3_bind_text(stmt, position, value, -1, SQLITE_TRANSIENT)
            case let value as Int:
                sqlite3_bind_int64(stmt, position, Int64(value))
            case let value as Double:
                sqlite3_bind_double(stmt, position, value)
            case is NSNull:
                sqlite3_bind_null(stmt, position)
            case Optional<Any>.none:
                sqlite3_bind_null(stmt, position)
            default:
                if let optional = param as Any?,
                   case Optional<Any>.none = optional {
                    sqlite3_bind_null(stmt, position)
                } else {
                    sqlite3_bind_text(stmt, position, String(describing: param), -1, SQLITE_TRANSIENT)
                }
            }
        }

        let result = sqlite3_step(stmt)
        if result != SQLITE_DONE && result != SQLITE_ROW {
            throw storageFailure(db, "Execution failed")
        }
    }

    private func hashToken(_ token: String) -> String {
        Self.sha256Hex(token)
    }

    /// The lowercase hex SHA-256 of a credential: how tokens and client secrets are kept.
    ///
    /// A fast hash is the right one here. Every value stored this way is 256 bits of
    /// generator output, so there is no dictionary to slow down, and a password KDF would cost
    /// every token request its latency for nothing.
    static func sha256Hex(_ value: String) -> String {
        let digest = SHA256.hash(data: Data(value.utf8))
        return digest.map { ($0 < 16 ? "0" : "") + String($0, radix: 16, uppercase: false) }.joined()
    }

    /// Generates a cryptographically secure random token
    ///
    /// Uses Swift Crypto's SymmetricKey for cross-platform random generation
    /// (works on both macOS and Linux)
    private func generateSecureToken(length: Int) -> String {
        // SymmetricKey generates cryptographically secure random bytes
        let key = SymmetricKey(size: .bits256)
        return key.withUnsafeBytes { bytes in
            bytes.prefix(length).map { ($0 < 16 ? "0" : "") + String($0, radix: 16, uppercase: false) }.joined()
        }
    }

    private func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        let data = try JSONEncoder().encode(value)
        return String(data: data, encoding: .utf8) ?? "[]"
    }

    private func decodeJSON<T: Decodable>(_ json: String, as type: T.Type) throws -> T {
        guard let data = json.data(using: .utf8) else {
            throw OAuthStorageError.databaseError("Invalid JSON string")
        }
        return try JSONDecoder().decode(type, from: data)
    }

    private func parseClient(from stmt: OpaquePointer?) throws -> RegisteredClient {
        guard let stmt = stmt else {
            throw OAuthStorageError.databaseError("Invalid statement")
        }

        let clientId = String(cString: sqlite3_column_text(stmt, 0))
        // Column 1 holds a hash of the secret, which is not the secret and is not returned.
        let clientName = String(cString: sqlite3_column_text(stmt, 2))
        let redirectUrisJson = String(cString: sqlite3_column_text(stmt, 3))
        let grantTypesJson = String(cString: sqlite3_column_text(stmt, 4))
        let tokenEndpointAuthMethod = String(cString: sqlite3_column_text(stmt, 5))
        let registrationDate = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))
        let scopeCeiling = sqlite3_column_text(stmt, 7).map {
            Set(String(cString: $0).split(separator: " ").map(String.init))
        }
        // NULL is a row from before the column existed, read as `.web` as it always was. Any
        // other value this build does not know is refused rather than guessed at.
        let applicationType: ApplicationType
        if let raw = sqlite3_column_text(stmt, 8).map({ String(cString: $0) }) {
            guard let known = ApplicationType(rawValue: raw) else {
                throw OAuthStorageError.databaseError("Unknown application_type '\(raw)' for client \(clientId)")
            }
            applicationType = known
        } else {
            applicationType = .web
        }

        let redirectUris: [String] = try decodeJSON(redirectUrisJson, as: [String].self)
        let grantTypes: [String] = try decodeJSON(grantTypesJson, as: [String].self)

        return RegisteredClient(
            clientId: clientId,
            clientSecret: nil,
            clientName: clientName,
            redirectUris: redirectUris,
            grantTypes: grantTypes,
            tokenEndpointAuthMethod: tokenEndpointAuthMethod,
            registrationDate: registrationDate,
            applicationType: applicationType,
            scopeCeiling: scopeCeiling,
            dpopBoundAccessTokens: sqlite3_column_int(stmt, 9) != 0
        )
    }

    private func parseAuthorizationCode(from stmt: OpaquePointer?) -> AuthorizationCode? {
        guard let stmt = stmt else { return nil }

        let code = String(cString: sqlite3_column_text(stmt, 0))
        let clientId = String(cString: sqlite3_column_text(stmt, 1))
        let redirectUri = String(cString: sqlite3_column_text(stmt, 2))
        let scope = sqlite3_column_text(stmt, 3).map { String(cString: $0) }
        let codeChallenge = sqlite3_column_text(stmt, 4).map { String(cString: $0) }
        let codeChallengeMethod = sqlite3_column_text(stmt, 5).map { String(cString: $0) }
        let expiresAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))
        let createdAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7))
        // Column 8 is `consumed`; 9 is the audience added in schema 6. A code stored before
        // that migration has NULL here, which reads as "granted for no particular resource" —
        // the honest answer, since it never was.
        let audience = sqlite3_column_text(stmt, 9)
            .map { String(cString: $0) }
            .flatMap { URL(string: $0) }
        // Column 10 is the subject added in schema 9; NULL for a code granted with nobody named.
        let subject = sqlite3_column_text(stmt, 10).map { String(cString: $0) }

        // Column 11 is the key binding added in schema 14; NULL for an unbound code.
        let dpopJkt = sqlite3_column_text(stmt, 11).map { String(cString: $0) }

        return AuthorizationCode(
            code: code,
            clientId: clientId,
            redirectUri: redirectUri,
            scope: scope,
            codeChallenge: codeChallenge,
            codeChallengeMethod: codeChallengeMethod,
            expiresAt: expiresAt,
            createdAt: createdAt,
            audience: audience,
            subject: subject,
            dpopJkt: dpopJkt
        )
    }
}

// MARK: - RefreshTokenInfo

/// Information about a valid refresh token
public struct RefreshTokenInfo: Sendable, Equatable {
    /// The client identifier that owns this token
    public let clientId: String
    /// The authorized scope for this token
    public let scope: String?
    /// When this token expires
    public let expiresAt: Date
    /// Who it was issued for — carried onto every access token it refreshes. `nil` when
    /// nobody was recorded.
    public let subject: String?
    /// The grant it was issued under, which every token refreshed from it also carries. `nil`
    /// for a token saved with none, and for every row from before schema 11.
    public let grantId: String?
    /// The RFC 7638 thumbprint of the DPoP key this token is bound to, or `nil` for a token that
    /// is not bound — RFC 9449 section 5. A bound token is refreshed only by a proof from this key.
    public let keyThumbprint: String?

    /// Creates the description of a refresh token, for a store to return.
    public init(
        clientId: String, scope: String?, expiresAt: Date, subject: String?, grantId: String? = nil,
        keyThumbprint: String? = nil
    ) {
        self.keyThumbprint = keyThumbprint
        self.clientId = clientId
        self.scope = scope
        self.expiresAt = expiresAt
        self.subject = subject
        self.grantId = grantId
    }
}

// MARK: - RefreshTokenClaim

/// What happened when a refresh token was presented for rotation.
///
/// A refresh token that has been exchanged is kept, marked, and not deleted, so presenting it
/// again can be told from presenting one that never existed (RFC 9700 §4.14.2).
public enum RefreshTokenClaim: Sendable, Equatable {
    /// The token was live and unspent, and is now spent. Exactly one caller of any number
    /// presenting it together receives this.
    case claimed(RefreshTokenInfo)
    /// The token was spent already, but inside its grace period and with its successor never
    /// presented: a client retrying after a lost response, not a replay. A fresh successor has
    /// been stored and the superseded one spent. See
    /// ``OAuthProviderStorage/rotateRefreshToken(token:clientId:defaultGrantId:successor:gracePeriod:now:)``.
    case regranted(RefreshTokenInfo)
    /// The token was spent already: it was exchanged for a successor, and someone is
    /// presenting it again. Carries the grant, so everything issued under it can be revoked.
    case replayed(grantId: String)
    /// The token is unknown, expired, revoked, or belongs to another client. Alike on purpose,
    /// and with no effect: a client that presents another's token must not be able to spend it,
    /// nor to trigger its revocation.
    case unusable
}

// MARK: - OAuthStorageError

/// Errors that can occur during OAuth storage operations
public enum OAuthStorageError: Error, Sendable {
    /// A database operation failed with the given message
    case databaseError(String)
}

// MARK: - SQLite Helpers

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// The error for a failed SQLite call.
///
/// A lock another connection still held after the busy timeout is the one failure the caller
/// should retry rather than report as broken, so it becomes `OAuthError.temporarilyUnavailable`
/// (which the HTTP layer answers with 503 and `Retry-After`). Everything else stays a
/// ``OAuthStorageError/databaseError(_:)`` carrying SQLite's message. Both are logged: this
/// failure used to leave no trace at all.
private func storageFailure(_ db: OpaquePointer?, _ what: String) -> Error {
    let code = sqlite3_errcode(db)
    let message = db.map { String(cString: sqlite3_errmsg($0)) } ?? "no connection"
    let primary = code & 0xFF
    #if canImport(os)
    Logger(subsystem: "com.swiftoauth.provider", category: "OAuthStorage")
        .error("\(what, privacy: .public): SQLite \(code, privacy: .public) \(message, privacy: .public)")
    #endif
    if primary == SQLITE_BUSY || primary == SQLITE_LOCKED {
        return OAuthError.temporarilyUnavailable(
            "The database is busy. Try again shortly.")
    }
    return OAuthStorageError.databaseError("\(what): \(message)")
}

/// Steps a statement: `true` for a row, `false` when it is finished, and a throw for anything
/// else. Reading anything but a row as "no row" is how a locked database used to look like a
/// client that was never registered.
private func stepReturnsRow(_ stmt: OpaquePointer?) throws -> Bool {
    switch sqlite3_step(stmt) {
    case SQLITE_ROW: return true
    case SQLITE_DONE: return false
    default: throw storageFailure(sqlite3_db_handle(stmt), "Failed to read")
    }
}

/// The wait budget the statements of one ``OAuthStorage`` share while another connection holds
/// a lock.
///
/// The actor runs one statement at a time, so a plain per-statement timeout stacks: with the
/// lock held longer than the timeout, the N-th concurrent caller waits N x timeout, which
/// outlasts client and proxy timeouts. Here the first statement to meet the lock waits at most
/// `timeout`; once that wait has expired the lock is known to be held, so the statements that
/// were queued behind it, and any that meet the lock for `cooldown` after, give up at once
/// instead of waiting again. The first statement to meet the lock after that starts a fresh
/// wait. Statements that never meet a lock never reach this object.
///
/// Only ever touched from SQLite's busy callback, which runs on the actor's thread inside a
/// statement, so it needs no lock of its own and is not `Sendable`.
private final class BusyBudget {
    let timeout: TimeInterval
    /// How long after an expired wait a newly blocked statement still fails at once.
    let cooldown: TimeInterval
    /// When the current wait stops, or `nil` before the first one.
    private var deadline: TimeInterval?
    /// Statements that met a lock, and the seconds spent waiting for it. Read by tests, which
    /// can then assert on how much waiting happened instead of on how long a clock says it took.
    private(set) var blockedStatements = 0
    private(set) var secondsSlept: TimeInterval = 0

    init(timeout: TimeInterval) {
        self.timeout = timeout
        self.cooldown = min(timeout, 1)
    }

    /// Whether SQLite should retry the blocked statement. `attempt` is 0 the first time this
    /// statement is blocked, and counts up with each retry.
    func shouldRetry(attempt: Int32) -> Bool {
        let now = ProcessInfo.processInfo.systemUptime
        if attempt == 0 {
            blockedStatements += 1
            // A statement is not blocked for the first time inside a live wait: statements run
            // serially, so one found here follows a wait that ended in success.
            if let expired = deadline, now >= expired, now < expired + cooldown {
                return false
            }
            deadline = now + timeout
        }
        guard let limit = deadline, now < limit else { return false }
        let steps: [Double] = [0.001, 0.002, 0.005, 0.010, 0.015, 0.020, 0.025, 0.025, 0.025, 0.050, 0.050, 0.100]
        let pause = min(steps[min(Int(attempt), steps.count - 1)], limit - now)
        guard let micros = UInt32(exactly: (pause * 1_000_000).rounded()), micros > 0 else { return false }
        usleep(micros)
        secondsSlept += Double(micros) / 1_000_000
        return true
    }
}

/// SQLite's busy callback: 1 to retry the statement, 0 to give up with `SQLITE_BUSY`.
private func busyHandlerCallback(_ context: UnsafeMutableRawPointer?, _ attempt: Int32) -> Int32 {
    guard let context else { return 0 }
    let budget = Unmanaged<BusyBudget>.fromOpaque(context).takeUnretainedValue()
    return budget.shouldRetry(attempt: attempt) ? 1 : 0
}

/// An open SQLite connection, closed in its own `deinit`.
///
/// Deliberately not `Sendable`: it is only ever held as isolated state of ``OAuthStorage``,
/// so the compiler, rather than a comment, is what keeps it on one actor.
private final class DatabaseHandle {
    let pointer: OpaquePointer

    /// Kept here so it outlives the connection that holds an unretained pointer to it:
    /// `deinit` closes the connection before stored properties are released.
    let budget: BusyBudget?

    init(_ pointer: OpaquePointer, budget: BusyBudget?) {
        self.pointer = pointer
        self.budget = budget
    }

    deinit {
        sqlite3_close(pointer)
    }
}
