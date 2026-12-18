import Foundation
import SwiftOAuthCore
import SwiftOAuthProvider

// One of two processes that write the same `oauth.db` at once. Test support, in no product.
//
// Usage: OAuthStorageContender <database path> <tag> <writes> <go file>
//
// The process opens the database, reports that it is ready by creating `<go file>.<tag>.ready`,
// waits for `<go file>` to appear, then makes `<writes>` writes of clients named `<tag>-<n>`.
// It prints one line, `done <ok> <failed> <first write seconds>`, and exits 0 if nothing failed.
// The parent holds the write lock on a third connection until both children are ready and then
// for a while after `<go file>` appears, so each child's first write meets a lock and waits: the
// collision is made, not hoped for, and the first write's duration is the evidence of it.

let arguments = CommandLine.arguments
guard arguments.count == 5, let writes = Int(arguments[3]), writes > 0 else {
    FileHandle.standardError.write(Data("usage: OAuthStorageContender <db> <tag> <writes> <go file>\n".utf8))
    exit(64)
}
let path = arguments[1]
let tag = arguments[2]
let goFile = arguments[4]

func exists(_ file: String) -> Bool { FileManager.default.fileExists(atPath: file) }

func contend() async -> (line: String, failed: Int) {
    do {
        // Waits long enough that a held lock is waited out however slowly the process that holds
        // it is scheduled; see `OAuthStorageBusyTests.patientTimeout`.
        let storage = try OAuthStorage(path: path, busyTimeout: 30)
        // A ready marker that cannot be written would leave the parent waiting out its bound, so refuse.
        guard FileManager.default.createFile(atPath: "\(goFile).\(tag).ready", contents: Data()) else {
            throw CocoaError(.fileWriteUnknown)
        }
        // A bounded wait, so a parent that died does not leave this process spinning.
        var polls = 0
        while !exists(goFile) && polls < 6_000 {
            try await Task.sleep(nanoseconds: 5_000_000)
            polls += 1
        }
        var ok = 0
        var failed = 0
        var firstWrite: Double = 0
        for index in 0..<writes {
            let started = ProcessInfo.processInfo.systemUptime
            do {
                try await storage.saveClient(RegisteredClient(
                    clientId: "\(tag)-\(index)", clientSecret: nil, clientName: "Contender \(tag)",
                    redirectUris: ["http://localhost:8080/callback"],
                    grantTypes: ["authorization_code"], tokenEndpointAuthMethod: "none",
                    registrationDate: Date()))
                ok += 1
            } catch {
                failed += 1
            }
            if index == 0 { firstWrite = ProcessInfo.processInfo.systemUptime - started }
        }
        return ("done \(ok) \(failed) \(firstWrite)", failed)
    } catch {
        return ("error \(error)", 1)
    }
}

let result = await contend()
print(result.line)
exit(result.failed == 0 && result.line.hasPrefix("done") ? 0 : 1)
