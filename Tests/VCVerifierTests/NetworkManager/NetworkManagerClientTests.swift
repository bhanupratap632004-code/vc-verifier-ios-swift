import XCTest

@testable import VCVerifier

/// Mirrors the Kotlin `NetworkManagerClientBytesTest` for `sendHTTPRequestForBytes`.
final class NetworkManagerClientTests: XCTestCase {
    private let url = "https://example.com/status"
    private let client = StubURLProtocol.networkManager()

    override func tearDown() {
        StubURLProtocol.reset()
        super.tearDown()
    }

    func testSharedClientIsOneInstance() {
        XCTAssertTrue(NetworkManagerClient.shared === NetworkManagerClient.shared)
    }

    func testBodyWithinMaxBytesIsReturned() async throws {
        let payload = Array("status-list-cwt".utf8)
        StubURLProtocol.serve(payload, at: url)

        let result = try await client.sendHTTPRequestForBytes(url: url, method: .get, maxBytes: 1_024)

        XCTAssertEqual(result, payload)
    }

    func testBodyOfExactlyMaxBytesIsReturned() async throws {
        let payload = [UInt8](repeating: 7, count: 8)
        StubURLProtocol.handler = { _ in
            .http(statusCode: 200, body: payload, chunkSize: 3, sendsContentLength: false)
        }

        let result = try await client.sendHTTPRequestForBytes(url: url, method: .get, maxBytes: 8)

        XCTAssertEqual(result, payload)
    }

    func testSendsMethodAndHeaders() async throws {
        StubURLProtocol.serve([1], at: url)

        _ = try await client.sendHTTPRequestForBytes(
            url: url,
            method: .get,
            headers: ["Accept": MdocStatusConstants.statusListTyp]
        )

        let request = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(StubURLProtocol.requests.count, 1)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.url?.absoluteString, url)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), MdocStatusConstants.statusListTyp)
    }

    func testContentLengthLargerThanMaxBytesIsRejected() async {
        StubURLProtocol.handler = { _ in .http(statusCode: 200, body: [UInt8](repeating: 1, count: 32)) }

        await assertRequestFailed(containing: "exceeds") {
            _ = try await self.client.sendHTTPRequestForBytes(url: self.url, method: .get, maxBytes: 8)
        }
    }

    func testChunkedBodyLargerThanMaxBytesIsRejected() async {
        StubURLProtocol.handler = { _ in
            .http(statusCode: 200, body: [UInt8](repeating: 2, count: 32), chunkSize: 5, sendsContentLength: false)
        }

        await assertRequestFailed(containing: "exceeds") {
            _ = try await self.client.sendHTTPRequestForBytes(url: self.url, method: .get, maxBytes: 8)
        }
        XCTAssertEqual(StubURLProtocol.requests.first?.url?.path, "/status")
    }

    func testUnsuccessfulResponseIsReportedAsAFailedRequest() async {
        StubURLProtocol.handler = { _ in .http(statusCode: 404, body: Array("not found".utf8)) }

        await assertRequestFailed(containing: "404") {
            _ = try await self.client.sendHTTPRequestForBytes(url: self.url, method: .get)
        }
        XCTAssertEqual(StubURLProtocol.requests.first?.url?.path, "/status")
    }

    func testEmptyBodyIsReportedAsAFailedRequest() async {
        StubURLProtocol.handler = { _ in .http(statusCode: 200, body: []) }

        await assertRequestFailed(containing: "Empty response body") {
            _ = try await self.client.sendHTTPRequestForBytes(url: self.url, method: .get)
        }
    }

    func testInvalidUrlIsReportedAsAFailedRequest() async {
        await assertRequestFailed(containing: "Invalid URL") {
            _ = try await self.client.sendHTTPRequestForBytes(url: "not a url", method: .get)
        }
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testNonHttpsUrlIsRejectedBeforeAnyRequest() async {
        StubURLProtocol.handler = { _ in .http(statusCode: 200, body: [0x01]) }

        for url in ["http://example.com/status", "ftp://example.com/status"] {
            await assertRequestFailed(containing: "Only https URLs are allowed") {
                _ = try await self.client.sendHTTPRequestForBytes(url: url, method: .get)
            }
        }
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testTimeoutIsReportedAsNetworkRequestTimeout() async {
        StubURLProtocol.handler = { _ in .failure(.timedOut) }

        do {
            _ = try await client.sendHTTPRequestForBytes(url: url, method: .get)
            XCTFail("Expected a timeout")
        } catch {
            XCTAssertEqual(error as? NetworkManagerClientExceptions, .networkRequestTimeout)
            XCTAssertEqual((error as? NetworkManagerClientExceptions)?.message, "Connection timeout")
        }
    }

    func testOtherFailuresAreReportedAsNetworkRequestFailed() async {
        StubURLProtocol.handler = { _ in .failure(.cannotConnectToHost) }

        await assertRequestFailed(containing: nil) {
            _ = try await self.client.sendHTTPRequestForBytes(url: self.url, method: .get)
        }
    }

    private func assertRequestFailed(
        containing text: String?,
        _ body: () async throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            try await body()
            XCTFail("Expected networkRequestFailed", file: file, line: line)
        } catch NetworkManagerClientExceptions.networkRequestFailed(let message) {
            if let text {
                XCTAssertTrue(message.contains(text), message, file: file, line: line)
            }
            XCTAssertTrue(
                NetworkManagerClientExceptions.networkRequestFailed(message).message
                    .hasPrefix("Network request failed with error response - "),
                file: file,
                line: line
            )
        } catch {
            XCTFail("Unexpected error \(error)", file: file, line: line)
        }
    }
}
