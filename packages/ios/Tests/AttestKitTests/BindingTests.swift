import XCTest
@testable import AttestKit

final class BindingTests: XCTestCase {
    func testClientDataIsBodyThenChallenge() {
        let challenge = Data([1, 2, 3])
        XCTAssertEqual(Binding.clientData(body: "ab", challenge: challenge), Data("ab".utf8) + challenge)
    }

    func testDecodesUnpaddedBase64URL() {
        XCTAssertEqual(Binding.decodeChallenge("-_8"), Data([0xfb, 0xff]))
        XCTAssertNil(Binding.decodeChallenge("***"))
    }

    func testSha256() {
        XCTAssertEqual(Binding.sha256(Data()).map { String(format: "%02x", $0) }.joined(),
                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    }
}
