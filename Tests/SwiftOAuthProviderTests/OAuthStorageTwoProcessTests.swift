import Foundation
import Testing
import ProcessKernel
import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// Two server processes over one `oauth.db`, as production runs it.
///
/// `OAuthStorageBusyTests` holds the lock on a second connection inside this process, which proves
/// the wait but not the deployment: two processes have separate address spaces, separate
/// connections and separate statement caches, and only the file is shared. This test starts two
/// real processes (`OAuthStorageContender`, a test-support executable in no product), makes both
/// of them meet a held write lock on their first write, releases it, and then reads every row
/// back from a third connection.
@Suite("OAuth storage — two processes, one database file")
struct OAuthStorageTwoProcessTests {

    static let writesPerProcess = 60
    static let lockHeldSeconds = 0.6

    /// The built contender, found next to the test bundle or under the package's `.build`.
    static func contender() -> String? {
        var candidates: [String] = []
        // Apple only. On Linux `Bundle.allBundles` segfaulted under Swift 6.2.4, and is not needed:
        // the test executable is `arguments[0]`, in the same directory as the contender.
        #if canImport(Darwin)
        for bundle in Bundle.allBundles where bundle.bundlePath.hasSuffix(".xctest") {
            candidates.append(bundle.bundleURL.deletingLastPathComponent()
                .appendingPathComponent("OAuthStorageContender").path)
        }
        #endif
        candidates.append(URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
            .appendingPathComponent("OAuthStorageContender").path)
        // Package root from this file: Tests/SwiftOAuthProviderTests/<file> -> three levels up.
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        candidates.append(root.appendingPathComponent(".build/debug/OAuthStorageContender").path)
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    struct Outcome: Sendable {
        let status: Int32
        let output: String
    }

    /// Runs the contender through `ProcessRunner`, which bounds the run and drains its pipes, on a
    /// thread of its own: the run blocks until the child exits, and the test must go on holding
    /// the lock meanwhile. The child waits for the `go` file, so a bound is what keeps a child
    /// whose parent died from outliving it.
    static func run(_ executable: String, arguments: [String]) async -> Outcome {
        await withCheckedContinuation { (continuation: CheckedContinuation<Outcome, Never>) in
            DispatchQueue.global().async {
                do {
                    let result = try ProcessRunner.run(
                        executable, arguments: arguments, mergeStderr: true, timeout: 120)
                    continuation.resume(returning: Outcome(status: result.exitCode, output: result.stdout))
                } catch {
                    continuation.resume(returning: Outcome(status: -1, output: "could not run: \(error)"))
                }
            }
        }
    }

    static func waitFor(_ files: [String], seconds: Double) async -> Bool {
        let deadline = ProcessInfo.processInfo.systemUptime + seconds
        while ProcessInfo.processInfo.systemUptime < deadline {
            if files.allSatisfy({ FileManager.default.fileExists(atPath: $0) }) { return true }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        return false
    }

    @Test("Two processes that both meet a held write lock wait it out, lose no write and fail none")
    func twoProcessesShareOneFile() async throws {
        let executable = try #require(Self.contender(), "OAuthStorageContender was not built")
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("oauth-two-process-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let database = directory + "/oauth.db"
        let go = directory + "/go"

        // The schema exists before either child opens the file.
        let storage = try OAuthStorage(path: database)
        let rival = try OAuthStorageBusyTests.Rival(path: database)

        let writes = String(Self.writesPerProcess)
        let a = Task { await Self.run(executable, arguments: [database, "a", writes, go]) }
        let b = Task { await Self.run(executable, arguments: [database, "b", writes, go]) }
        let ready = await Self.waitFor(["\(go).a.ready", "\(go).b.ready"], seconds: 60)
        #expect(ready, "both processes should open the database and report ready")

        // Take the lock, release the children onto it, and hold it.
        try rival.run("BEGIN EXCLUSIVE")
        let released = FileManager.default.createFile(atPath: go, contents: Data())
        #expect(released, "the go file must exist for the contenders to start")
        // On a thread of its own, not a task: both children are blocked on this lock, and so may be
        // the pool this test runs on; see `Rival.release`.
        try await rival.release("COMMIT", after: Self.lockHeldSeconds).wait()

        let outcomes = [await a.value, await b.value]

        for (tag, outcome) in zip(["a", "b"], outcomes) {
            let fields = outcome.output.split(whereSeparator: \.isWhitespace).map(String.init)
            #expect(outcome.status == 0, "\(tag): \(outcome.output)")
            #expect(fields.count == 4 && fields[0] == "done", "\(tag): \(outcome.output)")
            guard fields.count == 4 else { continue }
            #expect(fields[1] == String(Self.writesPerProcess), "\(tag) wrote \(fields[1])")
            #expect(fields[2] == "0", "\(tag) had \(fields[2]) failed writes")
            // The first write met the held lock, so it took about as long as the lock was held.
            // A lower bound only: how long it took beyond that is the machine's business.
            let first = Double(fields[3]) ?? 0
            #expect(first >= Self.lockHeldSeconds * 0.5,
                    "\(tag)'s first write took \(first) s: it never met the lock, so nothing was proved")
        }

        // Every row, read back on a third connection.
        for tag in ["a", "b"] {
            for index in 0..<Self.writesPerProcess {
                #expect(try await storage.getClient(clientId: "\(tag)-\(index)")?.clientName == "Contender \(tag)",
                        "lost write \(tag)-\(index)")
            }
        }
    }
}
