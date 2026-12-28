import Foundation

/// HTTP methods supported by `NetworkManagerClient`. Mirrors the Kotlin `HttpMethod`.
enum HttpMethod: String, Sendable {
    case get = "GET"
    case post = "POST"
}

/// The library's one HTTP client. Every network call goes through `NetworkManagerClient.shared`, so all calls share
/// one `URLSession` and the same limits. Mirrors the Kotlin `NetworkManagerClient`.
final class NetworkManagerClient: Sendable {
    /// Whole-call deadline for HTTP fetches, as in Kotlin. Size limits alone do not stop a slow chunked drip.
    static let httpCallTimeoutSeconds: TimeInterval = 30

    static let shared = NetworkManagerClient()

    private let session: URLSession

    convenience init() {
        self.init(configuration: .ephemeral)
    }

    /// Sets the timeouts and caching on `configuration`, then uses it. Tests pass one with a stub `URLProtocol`.
    init(configuration: URLSessionConfiguration, callTimeoutSeconds: TimeInterval = httpCallTimeoutSeconds) {
        // The resource timeout bounds the whole call, like OkHttp's callTimeout.
        configuration.timeoutIntervalForRequest = callTimeoutSeconds
        configuration.timeoutIntervalForResource = callTimeoutSeconds
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.urlCache = nil
        session = URLSession(configuration: configuration)
    }

    /// Fetches the response body as bytes, reading at most `maxBytes`. Mirrors the Kotlin `sendHTTPRequestForBytes`.
    ///
    /// Throws `NetworkManagerClientExceptions.networkRequestTimeout` on a timeout, and
    /// `NetworkManagerClientExceptions.networkRequestFailed` for an unsuccessful status, an empty body, a body over
    /// `maxBytes`, or any other failure.
    func sendHTTPRequestForBytes(
        url: String,
        method: HttpMethod,
        headers: [String: String]? = nil,
        maxBytes: Int = MdocStatusConstants.maxStatusListBytes
    ) async throws -> [UInt8] {
        do {
            let request = try makeRequest(url: url, method: method, headers: headers)
            let (bytes, response) = try await session.bytes(for: request)
            try requireSuccess(response, url: url)
            return try await readBounded(
                bytes,
                expectedContentLength: response.expectedContentLength,
                maxBytes: maxBytes
            )
        } catch let error as URLError where error.code == .timedOut {
            throw NetworkManagerClientExceptions.networkRequestTimeout
        } catch {
            throw NetworkManagerClientExceptions.networkRequestFailed(Self.message(of: error))
        }
    }

    private func makeRequest(url: String, method: HttpMethod, headers: [String: String]?) throws -> URLRequest {
        guard let requestUrl = URL(string: url), requestUrl.scheme != nil, requestUrl.host != nil else {
            throw NetworkRequestError("Invalid URL \(url)")
        }
        // The URL comes from the credential, so plain http is refused here and not left to the app's ATS settings.
        guard requestUrl.scheme?.lowercased() == "https" else {
            throw NetworkRequestError("Only https URLs are allowed: \(url)")
        }
        var request = URLRequest(url: requestUrl)
        request.httpMethod = method.rawValue
        for (name, value) in headers ?? [:] {
            request.addValue(value, forHTTPHeaderField: name)
        }
        if method == .post {
            // Kotlin sends an empty FormBody when there are no body params.
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data()
        }
        return request
    }

    private func requireSuccess(_ response: URLResponse, url: String) throws {
        guard let httpResponse = response as? HTTPURLResponse else {
            throw NetworkRequestError("Not an HTTP response for \(url)")
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw NetworkRequestError("HTTP \(httpResponse.statusCode) for \(url)")
        }
    }

    /// Reads the body without ever holding more than `maxBytes`, as the Kotlin `readBounded` does.
    private func readBounded(
        _ bytes: URLSession.AsyncBytes,
        expectedContentLength: Int64,
        maxBytes: Int
    ) async throws -> [UInt8] {
        guard maxBytes > 0 else {
            throw NetworkRequestError("maxBytes must be positive")
        }
        if expectedContentLength > Int64(maxBytes) {
            throw NetworkRequestError("Response body exceeds \(maxBytes) bytes")
        }
        var body: [UInt8] = []
        body.reserveCapacity(expectedContentLength > 0 ? Int(expectedContentLength) : min(maxBytes, 1024))
        for try await byte in bytes {
            if body.count >= maxBytes {
                throw NetworkRequestError("Response body exceeds \(maxBytes) bytes")
            }
            body.append(byte)
        }
        if body.isEmpty {
            throw NetworkRequestError("Empty response body")
        }
        return body
    }

    private static func message(of error: Error) -> String {
        if let error = error as? NetworkRequestError {
            return error.message
        }
        return error.localizedDescription
    }
}

/// A failed request before it is reported as `NetworkManagerClientExceptions.networkRequestFailed`.
private struct NetworkRequestError: Error {
    let message: String

    init(_ message: String) {
        self.message = message
    }
}
