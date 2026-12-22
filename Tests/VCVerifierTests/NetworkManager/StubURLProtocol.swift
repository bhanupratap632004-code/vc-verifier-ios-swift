import Foundation

@testable import VCVerifier

/// Serves canned HTTP responses to a `NetworkManagerClient` in tests, so no test touches the network. Plays the part
/// of the Kotlin tests' `MockWebServer` and `mockHttpBytesResponse`.
///
/// Set `StubURLProtocol.handler` in `setUp` and call `reset()` in `tearDown`. Test classes run one at a time in a
/// process, so one handler is enough.
final class StubURLProtocol: URLProtocol {
    enum Response {
        /// `chunkSize` sends the body in pieces; `sendsContentLength` false leaves Content-Length out, like a
        /// chunked response.
        case http(statusCode: Int, body: [UInt8], chunkSize: Int? = nil, sendsContentLength: Bool = true)
        case failure(URLError.Code)
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var storedHandler: (@Sendable (URLRequest) -> Response)?
    nonisolated(unsafe) private static var storedRequests: [URLRequest] = []

    /// Answers every request. With no handler, requests fail as if offline.
    static var handler: (@Sendable (URLRequest) -> Response)? {
        get { locked { storedHandler } }
        set { locked { storedHandler = newValue } }
    }

    /// Every request received since the last `reset()`, in order.
    static var requests: [URLRequest] {
        locked { storedRequests }
    }

    static func reset() {
        locked {
            storedHandler = nil
            storedRequests = []
        }
    }

    /// `NSLocking.withLock` needs iOS 16, and the package supports iOS 15.
    private static func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// Serves `body` for `url` and 404 for any other URL.
    static func serve(_ body: [UInt8], at url: String) {
        handler = { request in
            request.url?.absoluteString == url ? .http(statusCode: 200, body: body) : .http(statusCode: 404, body: [])
        }
    }

    /// A client whose requests all go to this stub.
    static func networkManager(callTimeoutSeconds: TimeInterval = NetworkManagerClient.httpCallTimeoutSeconds)
        -> NetworkManagerClient
    {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        return NetworkManagerClient(configuration: configuration, callTimeoutSeconds: callTimeoutSeconds)
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let request = self.request
        Self.locked { Self.storedRequests.append(request) }
        guard let url = request.url, let response = Self.handler?(request) else {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        }
        switch response {
        case .failure(let code):
            client?.urlProtocol(self, didFailWithError: URLError(code))
        case .http(let statusCode, let body, let chunkSize, let sendsContentLength):
            let headers = sendsContentLength ? ["Content-Length": String(body.count)] : [:]
            let httpResponse = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            )!
            client?.urlProtocol(self, didReceive: httpResponse, cacheStoragePolicy: .notAllowed)
            let size = max(chunkSize ?? body.count, 1)
            var start = 0
            while start < body.count {
                let end = min(start + size, body.count)
                client?.urlProtocol(self, didLoad: Data(body[start..<end]))
                start = end
            }
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() {}
}
