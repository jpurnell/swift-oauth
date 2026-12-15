import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// Pins what already holds, before DPoP is finished (phase P0). None of these change behaviour;
/// each makes a claim the README relies on something a test would catch if it broke.
@Suite("RFC 9449 — pinned behaviour")
struct DPoPPinTests {

    private func b64(_ text: String) -> String { Base64URL.encode(Data(text.utf8)) }

    /// RFC 9449 Figure 13: a third-party proof, ES256. This package's algorithm policy refuses
    /// ES256, so it is refused here whatever else is right about it (method, URI, time).
    @Test("The RFC 9449 Figure 13 proof (ES256) is refused as an algorithm, not for another reason")
    func rfcProofIsRefusedForItsAlgorithm() throws {
        let proof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA"
        let url = try #require(URL(string: "https://resource.example.org/protectedresource"))
        do {
            _ = try DPoPProof.verify(
                proof, method: "GET", url: url, now: Date(timeIntervalSince1970: 1_562_262_618))
            Issue.record("an ES256 proof was accepted")
        } catch SigningError.algorithmNotAllowed {
            // expected
        }
    }

    /// RFC 9449 section 4.3 item 7 (public key only). A `jwk` carrying the private scalar `d` is
    /// refused; SwiftSigning does the refusal and this pins that it keeps doing it.
    @Test("A proof whose jwk carries a private member is refused")
    func privateJWKIsRefused() throws {
        let header = #"{"typ":"dpop+jwt","alg":"ES384","jwk":{"kty":"EC","crv":"P-384","x":"AAAA","y":"AAAA","d":"AAAA"}}"#
        let payload = #"{"htm":"GET","htu":"https://a.example/r","iat":1,"jti":"x"}"#
        let proof = "\(b64(header)).\(b64(payload)).\(b64("sig"))"
        let url = try #require(URL(string: "https://a.example/r"))
        #expect(throws: DPoPProof.Failure.missingKey) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: Date(timeIntervalSince1970: 1))
        }
    }
}
