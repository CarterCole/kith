import Foundation

/// The hub's HTTP API, as the app uses it. kith-mobile builds and checks what is signed;
/// this only moves JSON.
struct Hub {
    let base: URL

    init(_ base: URL) { self.base = base }

    /// `https://hub.example`, with no trailing slash, as kith-mobile compares links.
    var origin: String {
        var s = base.absoluteString
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    struct HTTPError: LocalizedError {
        let status: Int
        let body: String
        var errorDescription: String? {
            if let d = body.data(using: .utf8),
               let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                let e = (j["error_description"] ?? j["error"]).map { "\($0)" }
                if let e { return "The hub said: \(e) (\(status))" }
            }
            return "The hub answered \(status)"
        }
    }

    private func url(_ path: String) -> URL {
        URL(string: origin + path)!
    }

    private func send(_ req: URLRequest) async throws -> Data {
        var req = req
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw HTTPError(status: status, body: String(decoding: data, as: UTF8.self))
        }
        return data
    }

    func get(_ pathOrURL: String, bearer: String? = nil) async throws -> Data {
        var req = URLRequest(url: pathOrURL.hasPrefix("http") ? URL(string: pathOrURL)! : url(pathOrURL))
        if let bearer { req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        return try await send(req)
    }

    func post(_ path: String, json body: String) async throws -> Data {
        var req = URLRequest(url: url(path))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data(body.utf8)
        return try await send(req)
    }

    func post(_ path: String, form: [(String, String)]) async throws -> Data {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let body = form
            .map { "\($0.0)=\($0.1.addingPercentEncoding(withAllowedCharacters: allowed)!)" }
            .joined(separator: "&")
        var req = URLRequest(url: url(path))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data(body.utf8)
        return try await send(req)
    }

    // MARK: the calls

    func kel(_ did: String) async throws -> String {
        String(decoding: try await get("/v1/kel/\(did)"), as: UTF8.self)
    }
}

func object(_ data: Data) throws -> [String: Any] {
    guard let o = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw KeyError.message("the hub sent something that is not a JSON object")
    }
    return o
}
