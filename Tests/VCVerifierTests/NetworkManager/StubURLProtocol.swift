import Foundation

@testable import VCVerifier

final class StubURLProtocol: URLProtocol {
    enum Response {
        case http(statusCode: Int, body: [UInt8], chunkSize: Int? = nil, sendsContentLength: Bool = true)
        case failure(URLError.Code)
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var storedHandler: (@Sendable (URLRequest) -> Response)?
    nonisolated(unsafe) private static var storedRequests: [URLRequest] = []

    static var handler: (@Sendable (URLRequest) -> Response)? {
        get { locked { storedHandler } }
        set { locked { storedHandler = newValue } }
    }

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

    static func serve(_ body: [UInt8], at url: String) {
        handler = { request in
            request.url?.absoluteString == url ? .http(statusCode: 200, body: body) : .http(statusCode: 404, body: [])
        }
    }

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
