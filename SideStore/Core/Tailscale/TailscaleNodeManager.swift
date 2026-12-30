#if os(iOS)
import Combine
import Darwin
import EmbeddedTailscaleSupport
import Foundation
import Minimuxer
import SwiftUI
import TailscaleKit
import UIKit

private enum TailscaleTaskContext {
    @TaskLocal static var isPerformingForegroundRecovery = false
}

private final class TimeoutCoordinator<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var finished = false
    private var operationTask: Task<Void, Never>?
    private var timerTask: Task<Void, Never>?

    func install(
        continuation: CheckedContinuation<T, Error>,
        timeout: TimeInterval,
        operation: @escaping @Sendable () async throws -> T
    ) {
        lock.lock()
        if finished {
            lock.unlock()
            continuation.resume(throwing: CancellationError())
            return
        }
        self.continuation = continuation
        lock.unlock()

        let operationTask = Task { [weak self] in
            do {
                let value = try await operation()
                self?.resume(.success(value))
            } catch {
                self?.resume(.failure(error))
            }
        }
        let timerTask = Task { [weak self] in
            do {
                let nanos = UInt64(max(0.001, timeout) * 1_000_000_000.0)
                try await Task.sleep(nanoseconds: nanos)
                self?.resume(.failure(TailscaleNodeError.operationTimedOut))
            } catch {
                // Cancelled when the operation completes first.
            }
        }

        lock.lock()
        if finished {
            lock.unlock()
            operationTask.cancel()
            timerTask.cancel()
        } else {
            self.operationTask = operationTask
            self.timerTask = timerTask
            lock.unlock()
        }
    }

    func resume(_ result: Result<T, Error>) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        let continuation = continuation
        self.continuation = nil
        let operationTask = operationTask
        let timerTask = timerTask
        self.operationTask = nil
        self.timerTask = nil
        lock.unlock()

        operationTask?.cancel()
        timerTask?.cancel()
        continuation?.resume(with: result)
    }
}

/// A bounded wait that also observes cancellation of the calling task. The
/// underlying operation may ignore cancellation (synchronous FFI/Go calls), so
/// callers must treat timeout as a failure rather than proof the operation stopped.
private func withTimeout<T: Sendable>(
    _ timeout: TimeInterval,
    operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    let coordinator = TimeoutCoordinator<T>()
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            coordinator.install(continuation: continuation, timeout: timeout, operation: operation)
        }
    } onCancel: {
        coordinator.resume(.failure(CancellationError()))
    }
}

private enum SOCKS5ProbeOutcome: Sendable {
    case proxyConnected
    case proxyRejected
    case proxyUnreachable
    case targetUnreachable(String)
    case timedOut
    case invalidTarget
}

private enum SOCKS5Probe {
    static func probe(
        loopbackHost: String,
        loopbackPort: UInt16,
        username: String,
        password: String,
        targetHost: String,
        targetPort: UInt16,
        timeout: TimeInterval
    ) -> SOCKS5ProbeOutcome {
        var targetFamily = AF_INET
        var targetAddr4 = in_addr()
        var targetAddr6 = in6_addr()
        let isV4 = inet_pton(AF_INET, targetHost, &targetAddr4) == 1
        let isV6 = !isV4 && inet_pton(AF_INET6, targetHost, &targetAddr6) == 1
        guard isV4 || isV6 else { return .invalidTarget }
        if isV6 { targetFamily = AF_INET6 }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return .proxyUnreachable }
        defer { close(fd) }

        var tv = timeval(
            tv_sec: Int(timeout),
            tv_usec: Int32((timeout - floor(timeout)) * 1_000_000)
        )
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var loopAddr = sockaddr_in()
        loopAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        loopAddr.sin_family = sa_family_t(AF_INET)
        loopAddr.sin_port = loopbackPort.bigEndian
        guard inet_pton(AF_INET, loopbackHost, &loopAddr.sin_addr) == 1 else {
            return .proxyUnreachable
        }
        let connectRC = withUnsafePointer(to: &loopAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connectRC != 0 {
            if errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT {
                return .timedOut
            }
            return .proxyUnreachable
        }

        func writeAll(_ bytes: [UInt8]) -> Bool {
            var offset = 0
            while offset < bytes.count {
                let n = bytes.withUnsafeBytes { raw -> ssize_t in
                    let base = raw.baseAddress!.advanced(by: offset)
                    return send(fd, base, bytes.count - offset, 0)
                }
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                offset += n
            }
            return true
        }
        func readExact(_ count: Int) -> [UInt8]? {
            var out = [UInt8](repeating: 0, count: count)
            var offset = 0
            while offset < count {
                let n = out.withUnsafeMutableBytes { raw -> ssize_t in
                    let base = raw.baseAddress!.advanced(by: offset)
                    return recv(fd, base, count - offset, 0)
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK { return nil }
                    return nil
                }
                if n == 0 { return nil }
                offset += n
            }
            return out
        }

        // Greeting: SOCKS5, offer no-auth + username/password.
        guard writeAll([0x05, 0x02, 0x00, 0x02]) else { return .timedOut }
        guard let greet = readExact(2), greet[0] == 0x05 else { return .timedOut }
        if greet[1] == 0xFF { return .proxyRejected }
        if greet[1] == 0x02 {
            let user = Array(username.utf8)
            let pass = Array(password.utf8)
            guard user.count <= 255, pass.count <= 255 else { return .proxyRejected }
            var auth: [UInt8] = [0x01, UInt8(user.count)]
            auth.append(contentsOf: user)
            auth.append(UInt8(pass.count))
            auth.append(contentsOf: pass)
            guard writeAll(auth) else { return .timedOut }
            guard let authReply = readExact(2), authReply[0] == 0x01 else { return .timedOut }
            guard authReply[1] == 0x00 else { return .proxyRejected }
        } else if greet[1] != 0x00 {
            return .proxyRejected
        }

        // CONNECT request to the configured device endpoint.
        var request: [UInt8] = [0x05, 0x01, 0x00]
        if isV4 {
            request.append(0x01)
            withUnsafeBytes(of: &targetAddr4) { request.append(contentsOf: $0) }
        } else {
            request.append(0x04)
            withUnsafeBytes(of: &targetAddr6) { request.append(contentsOf: $0) }
        }
        request.append(UInt8(targetPort >> 8))
        request.append(UInt8(targetPort & 0xff))
        guard writeAll(request) else { return .timedOut }
        guard let reply = readExact(4), reply[0] == 0x05 else { return .timedOut }
        if reply[1] != 0x00 {
            return .targetUnreachable("SOCKS5 CONNECT reply=\(reply[1])")
        }
        // Consume the bound address so the proxy connection is closed cleanly.
        let remaining: Int
        switch reply[3] {
        case 0x01: remaining = 4 + 2
        case 0x04: remaining = 16 + 2
        case 0x03:
            guard let len = readExact(1) else { return .timedOut }
            remaining = Int(len[0]) + 2
        default: remaining = 0
        }
        if remaining > 0 { _ = readExact(remaining) }
        return .proxyConnected
    }
}

@available(iOS 17.0, *)
private struct SideStoreTailscaleLogger: LogSink {
    let fileDescriptor: Int32
    var logFileHandle: Int32? { fileDescriptor }
    func log(_ message: String) {
        debugLog("[TailscaleKit] \(TailscaleNodeManager.sanitizeLog(message))")
    }
}

@available(iOS 17.0, *)
@MainActor
final class TailscaleNodeManager: ObservableObject {
    static let shared = TailscaleNodeManager()

    enum State: Equatable {
        case idle
        case starting
        case authenticating
        case connected(ip: String)
        case failed(String)

        var description: String {
            switch self {
            case .idle: "Not connected"
            case .starting: "Starting embedded node"
            case .authenticating: "Waiting for Tailscale authorisation"
            case .connected(let ip): "Connected · \(ip)"
            case .failed(let reason): "Failed · \(reason)"
            }
        }
    }

    @Published private(set) var state: State = .idle

    private static let startupTimeout: TimeInterval = 300
    private static let closeTimeout: TimeInterval = 5
    private static let loopbackTimeout: TimeInterval = 5
    private static let statusTimeout: TimeInterval = 8
    private static let localTransportProbeTimeout: TimeInterval = 4
    private static let minimuxerStopTimeout: TimeInterval = 10

    private var node: TailscaleNode?
    private var upTask: Task<String, Error>?
    private let startupFlight = AsyncSingleFlight<String>()
    private var lifecycleGeneration: UInt64 = 0
    private var stoppingTask: Task<Void, Never>?
    private var stoppingTaskID: UUID?
    private var logPipe: Pipe?
    private var logReaderTask: Task<Void, Never>?
    private var authSheetTask: Task<Void, Never>?
    private var cachedLoopback: TailscaleNode.LoopbackConfig?
    private var authURLPresentationGate = AuthURLPresentationGate()
    private var foregroundRecoveryTask: Task<Bool, Error>?
    private var foregroundRecoveryID: UUID?
    private var requiresForegroundTransportValidation = false

    private init() {}

    // MARK: - Log / error sanitization

    nonisolated static func sanitizeLog(_ message: String) -> String {
        var out = message
        let patterns: [(String, String)] = [
            (#"(?i)https?://[^\s]+"#, "<URL redacted>"),
            (#"(?i)\b(?:tskey|hskey)-[A-Za-z0-9_\-]+"#, "<key redacted>"),
            (#"(?i)(authorization|proxy-authorization|basic|bearer)\s+[A-Za-z0-9+/=._\-]+"#, "$1 <redacted>"),
            (#"(?i)(proxyCredential|localAPIKey|password|passwd|token|secret)\s*[=:]\s*[^\s,;]+"#, "$1=<redacted>"),
        ]
        for (pattern, replacement) in patterns {
            out = out.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
        }
        return out
    }

    private static func sanitizedError(_ error: Error) -> String {
        sanitizeLog(error.localizedDescription)
    }

    // MARK: - Lifecycle helpers

    private func waitForForegroundRecoveryIfNeeded() async throws {
        guard !TailscaleTaskContext.isPerformingForegroundRecovery, let task = foregroundRecoveryTask else { return }
        _ = try await task.value
    }

    /// Starts or confirms the persistent app-scoped node. A retained Swift object
    /// is not considered proof of health; an already-connected node is checked
    /// through statusJSON(), which does not depend on the cached SOCKS listener.
    func authenticate() async throws {
        try await waitForForegroundRecoveryIfNeeded()
        try await authenticateUnlocked()
    }

    private func authenticateUnlocked() async throws {
        try Task.checkCancellation()
        if let stoppingTask {
            await stoppingTask.value
        }
        if case .connected = state, let node {
            switch await probeBackendStatus(node) {
            case .online:
                try await refreshLoopbackAndInstallProxyIfSelected(node)
                return
            case .notReady(let detail):
                throw TailscaleNodeError.backendNotReady(detail)
            case .unavailable(let detail):
                throw TailscaleNodeError.backendNotReady(detail)
            }
        }

        try Task.checkCancellation()
        _ = try await startupFlight.run { [weak self] in
            guard let self else { throw TailscaleNodeError.nodeReleased }
            return try await self.performStartup()
        }
    }

    func startIfConfigured() async throws {
        guard ConnectionConfig.shared.useTailscaleTransport else { return }
        try await waitForForegroundRecoveryIfNeeded()
        try await startIfConfiguredUnlocked()
    }

    private func startIfConfiguredUnlocked() async throws {
        try Task.checkCancellation()
        guard ConnectionConfig.shared.useTailscaleTransport else { return }
        let proxy = try await prepareForTransportSelectionUnlocked()
        activateTransport(using: proxy)
    }

    func applicationDidEnterBackground() {
        guard ConnectionConfig.shared.useTailscaleTransport else { return }
        // Keep the userspace node and retained tunnel intact. iOS may suspend
        // their maintenance, but tearing them down would discard viable sessions.
        requiresForegroundTransportValidation = true
    }

    func networkPathDidChange() {
        guard !Task.isCancelled,
              ConnectionConfig.shared.useTailscaleTransport else { return }
        requiresForegroundTransportValidation = true
    }

    func applicationWillEnterForeground() {
        guard ConnectionConfig.shared.useTailscaleTransport else { return }
        requiresForegroundTransportValidation = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let retained = try await self.ensureTransportReadyForCurrentState()
                debugLog("[TailscaleNodeManager] foreground readiness completed (retained=\(retained))")
            } catch {
                debugLog("[TailscaleNodeManager] foreground readiness failed: \(Self.sanitizedError(error))")
            }
        }
    }

    /// Called by app readiness checks as well as the foreground lifecycle hook.
    /// A single flight prevents concurrent refresh and scene callbacks from
    /// restarting the same node twice. The return value permits Minimuxer to
    /// reuse a tunnel that was independently validated on the existing adapter.
    func ensureTransportReadyForCurrentState() async throws -> Bool {
        guard ConnectionConfig.shared.useTailscaleTransport else {
            requiresForegroundTransportValidation = false
            return false
        }
        if TailscaleTaskContext.isPerformingForegroundRecovery {
            // Re-entered from Minimuxer while the recovery task is restarting it.
            // Never await our own task here; the outer recovery will finish and
            // the next readiness pass observes the settled state.
            return false
        }
        if let foregroundRecoveryTask {
            return try await foregroundRecoveryTask.value
        }
        guard requiresForegroundTransportValidation else {
            try await startIfConfiguredUnlocked()
            return false
        }

        let recoveryID = UUID()
        let task = Task { @MainActor [weak self] in
            guard let self else { throw TailscaleNodeError.nodeReleased }
            return try await TailscaleTaskContext.$isPerformingForegroundRecovery.withValue(true) {
                try await self.recoverForegroundTransport()
            }
        }
        foregroundRecoveryID = recoveryID
        foregroundRecoveryTask = task
        do {
            let retainedTunnelWasValidated = try await task.value
            if foregroundRecoveryID == recoveryID {
                foregroundRecoveryTask = nil
                foregroundRecoveryID = nil
            }
            return retainedTunnelWasValidated
        } catch {
            if foregroundRecoveryID == recoveryID {
                foregroundRecoveryTask = nil
                foregroundRecoveryID = nil
            }
            throw error
        }
    }

    private enum EmbeddedTransportProbe {
        case healthy
        case definitivelyClosed(String)
        case transientFailure(String)
        case backendNotReady(String)

        var policyResult: EmbeddedTransportProbeResult {
            switch self {
            case .healthy: .healthy
            case .definitivelyClosed: .definitivelyClosed
            case .transientFailure: .transientFailure
            case .backendNotReady: .backendNotReady
            }
        }

        var detail: String? {
            switch self {
            case .healthy: nil
            case .definitivelyClosed(let detail), .transientFailure(let detail), .backendNotReady(let detail): detail
            }
        }
    }

    private enum EmbeddedBackendStatus {
        case online
        case notReady(String)
        case unavailable(String)
    }

    private func probeBackendStatus(_ node: TailscaleNode) async -> EmbeddedBackendStatus {
        do {
            let data = try await withTimeout(Self.statusTimeout) {
                try await node.statusJSON()
            }
            let status = try JSONDecoder().decode(IpnState.Status.self, from: data)
            guard status.BackendState == "Running", status.SelfStatus?.Online == true else {
                return .notReady(
                    "BackendState=\(status.BackendState), online=\(String(describing: status.SelfStatus?.Online))"
                )
            }
            return .online
        } catch {
            return .unavailable(Self.sanitizedError(error))
        }
    }

    private func probeEmbeddedTransport() async -> EmbeddedTransportProbe {
        guard let node else {
            return .definitivelyClosed("no embedded node is retained")
        }

        let backendStatus = await probeBackendStatus(node)
        let localProbe = await probeLocalSOCKSTransport(node)
        switch localProbe {
        case .healthy:
            switch backendStatus {
            case .online:
                return .healthy
            case .notReady(let reason):
                return .backendNotReady(reason)
            case .unavailable(let reason):
                return .backendNotReady("statusJSON() could not confirm backend health: \(reason)")
            }
        case .definitivelyClosed, .transientFailure, .backendNotReady:
            return localProbe
        }
    }

    private func refreshLoopbackAndInstallProxyIfSelected(_ node: TailscaleNode) async throws {
        let loopback = try await withTimeout(Self.loopbackTimeout) {
            try await node.loopback()
        }
        let changed = cachedLoopback?.address != loopback.address
            || cachedLoopback?.proxyCredential != loopback.proxyCredential
            || cachedLoopback?.localAPIKey != loopback.localAPIKey
        cachedLoopback = loopback
        guard changed || ConnectionConfig.shared.tailscaleProxyConfiguration == nil else { return }
        if ConnectionConfig.shared.useTailscaleTransport {
            let proxy = try Self.makeProxyConfiguration(from: loopback)
            activateTransport(using: proxy)
        }
    }

    /// Exercises the authenticated local SOCKS5 listener and a CONNECT through
    /// it to the configured device endpoint. This cannot be bypassed by
    /// URLSession's loopback proxy exception rules and verifies both credentials
    /// and the tailnet forwarding path.
    private func probeLocalSOCKSTransport(_ node: TailscaleNode) async -> EmbeddedTransportProbe {
        do {
            try await refreshLoopbackAndInstallProxyIfSelected(node)
            guard let loopback = cachedLoopback else {
                return .definitivelyClosed("TailscaleKit returned no loopback endpoint")
            }
            let proxy = try Self.makeProxyConfiguration(from: loopback)
            activateTransport(using: proxy)

            let targetHost = ConnectionConfig.shared.tailscaleTargetIp
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard Self.isValidIPAddress(targetHost) else {
                return .definitivelyClosed("configured Tailscale target IP is invalid")
            }
            let targetPort = minimuxer.gateway.servicePort
            guard targetPort > 0 else {
                return .definitivelyClosed("configured Remote Pairing port is invalid")
            }
            let probeTimeout = Self.localTransportProbeTimeout
            let outcome = try await withTimeout(probeTimeout) {
                SOCKS5Probe.probe(
                    loopbackHost: proxy.address,
                    loopbackPort: proxy.port,
                    username: proxy.username,
                    password: proxy.password,
                    targetHost: targetHost,
                    targetPort: targetPort,
                    timeout: probeTimeout
                )
            }
            switch outcome {
            case .proxyConnected:
                return .healthy
            case .proxyRejected:
                return .definitivelyClosed("local SOCKS5 proxy rejected credentials")
            case .proxyUnreachable:
                return .definitivelyClosed("local SOCKS5 listener refused the connection")
            case .targetUnreachable(let detail):
                return .transientFailure("local SOCKS5 proxy is up but device endpoint is unreachable (\(detail))")
            case .timedOut:
                return .transientFailure("local SOCKS5 probe timed out")
            case .invalidTarget:
                return .definitivelyClosed("configured Tailscale target IP is invalid")
            }
        } catch {
            return .transientFailure(Self.sanitizedError(error))
        }
    }

    private func recoverForegroundTransport() async throws -> Bool {
        guard !Task.isCancelled else { throw CancellationError() }
        switch state {
        case .starting, .authenticating:
            try await authenticateUnlocked()
        default:
            break
        }
        guard !Task.isCancelled else { throw CancellationError() }

        if node == nil {
            let proxy = try await prepareForTransportSelectionUnlocked()
            guard !Task.isCancelled else { throw CancellationError() }
            activateTransport(using: proxy)
        } else if let node {
            try await refreshLoopbackAndInstallProxyIfSelected(node)
        }
        guard !Task.isCancelled else { throw CancellationError() }

        let probe = await probeEmbeddedTransport()
        guard !Task.isCancelled else { throw CancellationError() }
        switch probe {
        case .healthy:
            requiresForegroundTransportValidation = false
            debugLog("[TailscaleNodeManager] foreground validation passed: statusJSON and authenticated local SOCKS5 probe both succeeded")
            return false
        case .transientFailure(let reason):
            throw TailscaleNodeError.foregroundRecoveryFailed(
                "the local transport probe failed transiently; the retained node and sessions were left intact (\(reason))"
            )
        case .backendNotReady(let reason):
            let retainedTunnelResult = await probeRetainedRPPairingTunnelSafely()
            guard !Task.isCancelled else { throw CancellationError() }
            switch retainedTunnelResult {
            case .alive:
                requiresForegroundTransportValidation = false
                debugLog("[TailscaleNodeManager] backend status is not ready, but the retained Remote Pairing CDTunnel passed a fresh RSD probe; preserving it")
                return true
            case .transientFailure:
                throw TailscaleNodeError.foregroundRecoveryFailed(
                    "the Tailscale backend is not ready and the retained Remote Pairing probe was inconclusive; the node and session were preserved (\(reason))"
                )
            case .stale:
                throw TailscaleNodeError.backendNotReady(
                    "the Tailscale backend is not ready and the retained Remote Pairing adapter is stale (\(reason))"
                )
            case .notAvailable:
                throw TailscaleNodeError.backendNotReady(reason)
            }
        case .definitivelyClosed(let closedReason):
            let retainedTunnelResult = await probeRetainedRPPairingTunnelSafely()
            guard !Task.isCancelled else { throw CancellationError() }
            switch retainedTunnelResult {
            case .alive:
                requiresForegroundTransportValidation = false
                debugLog("[TailscaleNodeManager] local SOCKS listener is closed, but the retained Remote Pairing CDTunnel passed a fresh RSD probe; preserving it")
                return true
            case .transientFailure:
                throw TailscaleNodeError.foregroundRecoveryFailed(
                    "the local SOCKS listener is closed, but the retained Remote Pairing probe was inconclusive; the node and session were preserved"
                )
            case .notAvailable:
                debugLog("[TailscaleNodeManager] local SOCKS listener is closed and no matching retained Remote Pairing tunnel is available")
            case .stale:
                debugLog("[TailscaleNodeManager] local SOCKS listener is closed and the retained Remote Pairing adapter was confirmed stale")
            }

            guard ForegroundTransportRecoveryPolicy.shouldRestartEmbeddedNode(
                for: probe.policyResult,
                retainedTunnelIsHealthy: false
            ) else {
                throw TailscaleNodeError.foregroundRecoveryFailed(
                    "the local SOCKS transport is closed but recovery was not authorised (\(closedReason))"
                )
            }
            debugLog("[TailscaleNodeManager] restarting the embedded node and dependent Minimuxer state after definitive local failure: \(closedReason)")
        }

        guard !Task.isCancelled else { throw CancellationError() }
        try await restartEmbeddedTransportForForeground()

        let restartedProbe = await probeEmbeddedTransport()
        guard case .healthy = restartedProbe else {
            throw TailscaleNodeError.foregroundRecoveryFailed(
                "the local SOCKS transport did not recover after one restart (\(restartedProbe.detail ?? "Tailscale backend is not ready"))"
            )
        }

        requiresForegroundTransportValidation = false
        debugLog("[TailscaleNodeManager] foreground recovery succeeded after one serialized embedded-transport restart")
        return false
    }

    private func probeRetainedRPPairingTunnelSafely() async -> RetainedRPPairingTunnelProbeResult {
        do {
            return try await withTimeout(Self.minimuxerStopTimeout) {
                await minimuxer.core.probeRetainedRPPairingTunnel()
            }
        } catch {
            return .transientFailure
        }
    }

    private func restartEmbeddedTransportForForeground() async throws {
        guard let pairingFile = PairingFileManager.shared.fetchPairingFile() else {
            throw TailscaleNodeError.pairingFileUnavailable
        }
        do {
            _ = try await withTimeout(Self.minimuxerStopTimeout) {
                try await minimuxerStop()
                return ()
            }
        } catch {
            throw TailscaleNodeError.foregroundRecoveryFailed(
                "Minimuxer could not be stopped cleanly before restarting the embedded transport (\(Self.sanitizedError(error)))"
            )
        }
        await stopNodeForRestart()

        let proxy = try await prepareForTransportSelectionUnlocked()
        activateTransport(using: proxy)
        try await AppBootManager.shared.startMinimuxerForForegroundRecovery(pairingFile: pairingFile)
    }

    /// Starts and validates the node without changing persisted connection
    /// settings. Settings UI uses this before committing a mode change.
    func prepareForTransportSelection() async throws -> Socks5ProxyConfiguration {
        try await waitForForegroundRecoveryIfNeeded()
        return try await prepareForTransportSelectionUnlocked()
    }

    private func prepareForTransportSelectionUnlocked() async throws -> Socks5ProxyConfiguration {
        try Task.checkCancellation()
        try validateTransportSelection()
        try await authenticateUnlocked()
        try Task.checkCancellation()
        guard let cachedLoopback else { throw TailscaleNodeError.noAddress }
        return try Self.makeProxyConfiguration(from: cachedLoopback)
    }

    func activateTransport(using proxy: Socks5ProxyConfiguration) {
        ConnectionConfig.shared.tailscaleProxyConfiguration = proxy
        minimuxer.setRequiresSocks5Proxy(true)
        minimuxer.setSocks5Proxy(proxy)
    }

    nonisolated static func isValidIPAddress(_ value: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1
    }

    private func validateTransportSelection() throws {
        let selectedBackend = GatewayBackend(rawValue: UserDefaults.standard.minimuxerGatewayBackend) ?? .idevice
        guard selectedBackend == .idevice else {
            throw TailscaleNodeError.unsupportedGatewayBackend
        }
        let activePairingProtocol = PairingFileManager.shared.preferredProtocol
            ?? PairingFileManager.shared.persistedActiveProtocol
        guard activePairingProtocol == .rppairing else {
            throw TailscaleNodeError.unsupportedPairingProtocol
        }
        let target = ConnectionConfig.shared.tailscaleTargetIp
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidIPAddress(target) else {
            throw TailscaleNodeError.invalidTargetAddress
        }
        guard minimuxer.gateway.servicePort > 0 else {
            throw TailscaleNodeError.invalidTargetPort
        }
    }

    private static func prepareStateDirectory() throws -> URL {
        var directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("SideStore/tsnet-state", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: directory.path
        )
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try directory.setResourceValues(resourceValues)
        return directory
    }

    private func performStartup() async throws -> String {
        lifecycleGeneration &+= 1
        let generation = lifecycleGeneration
        state = .starting

        do {
            let directory = try Self.prepareStateDirectory()

            let pipe = Pipe()
            let config = Configuration(
                hostName: "sidestore",
                path: directory.path,
                authKey: "", // Empty enables Tailscale's browser-based authorisation.
                controlURL: "https://connect.stuff.jjay.dev",
                ephemeral: false // Preserve the node identity across refreshes and launches.
            )
            let logger = SideStoreTailscaleLogger(fileDescriptor: pipe.fileHandleForWriting.fileDescriptor)
            let newNode = try TailscaleNode(config: config, logger: logger)
            node = newNode
            logPipe = pipe

            // Cache this before up(): older libtailscale builds held the actor during
            // interactive login, making later loopback() calls wait behind the login.
            let loopback = try await withTimeout(Self.loopbackTimeout) {
                try await newNode.loopback()
            }
            try requireCurrentStartup(generation)
            cachedLoopback = loopback

            let startupTimeout = Self.startupTimeout
            let task = Task { [weak newNode] () throws -> String in
                guard let node = newNode else { throw TailscaleNodeError.nodeReleased }
                try Task.checkCancellation()
                return try await withTimeout(startupTimeout) {
                    try await node.up()
                    guard let ip = try await node.addrs().ip4 else { throw TailscaleNodeError.noAddress }
                    return ip
                }
            }
            upTask = task
            startLogReader(pipe: pipe, upTask: task, generation: generation)

            let ip = try await task.value
            try requireCurrentStartup(generation)
            try await refreshLoopbackAndInstallProxyIfSelected(newNode)
            guard !Task.isCancelled else { throw CancellationError() }
            state = .connected(ip: ip)
            debugLog("[TailscaleNodeManager] Embedded node connected: \(ip)")
            return ip
        } catch {
            guard generation == lifecycleGeneration else { throw error }
            await teardownNode()
            guard generation == lifecycleGeneration else { throw error }
            let safe = Self.sanitizedError(error)
            state = .failed(safe)
            throw error
        }
    }

    private func requireCurrentStartup(_ generation: UInt64) throws {
        guard generation == lifecycleGeneration, !Task.isCancelled else {
            throw CancellationError()
        }
    }

    private func startLogReader(
        pipe: Pipe,
        upTask: Task<String, Error>,
        generation: UInt64
    ) {
        logReaderTask = Task { @MainActor [weak self] in
            do {
                for try await line in pipe.fileHandleForReading.bytes.lines {
                    guard let self, self.lifecycleGeneration == generation else { return }
                    guard let url = Self.authURL(from: line),
                          self.authURLPresentationGate.allowPresentation() else { continue }
                    self.state = .authenticating
                    self.beginAuthPresentation(url: url, generation: generation)
                }
            } catch {
                guard let self, self.lifecycleGeneration == generation else { return }
                debugLog("[TailscaleNodeManager] Log stream ended: \(Self.sanitizedError(error))")
            }
        }
    }

    private func beginAuthPresentation(url: URL, generation: UInt64) {
        authSheetTask?.cancel()
        let taskForSheet = upTask
        authSheetTask = Task { @MainActor [weak self] in
            let outcome = await TailscaleWebAuth.present(url: url, dismissWhen: taskForSheet)
            guard let self, self.lifecycleGeneration == generation else { return }
            self.authSheetTask = nil
            switch outcome {
            case .completed:
                break
            case .cancelled, .failed, .failedToPresent:
                await self.cancelInteractiveLogin(generation: generation)
            }
        }
    }

    func stop() async {
        if let stoppingTask {
            await stoppingTask.value
            return
        }
        let recoveryTask = foregroundRecoveryTask
        recoveryTask?.cancel()
        startupFlight.cancel()
        upTask?.cancel()
        authSheetTask?.cancel()

        let stopID = UUID()
        stoppingTaskID = stopID
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            self.lifecycleGeneration &+= 1
            await self.teardownNode()
            _ = try? await withTimeout(Self.closeTimeout) {
                await self.startupFlight.cancelAndWait()
            }
            if let recoveryTask {
                _ = try? await withTimeout(Self.closeTimeout) {
                    _ = await recoveryTask.result
                }
            }
            self.state = .idle
        }
        stoppingTask = task
        await task.value
        if stoppingTaskID == stopID {
            stoppingTask = nil
            stoppingTaskID = nil
        }
    }

    private func stopNodeForRestart() async {
        lifecycleGeneration &+= 1
        startupFlight.cancel()
        upTask?.cancel()
        authSheetTask?.cancel()
        await teardownNode()
        _ = try? await withTimeout(Self.closeTimeout) {
            await self.startupFlight.cancelAndWait()
        }
    }

    private func teardownNode() async {
        ConnectionConfig.shared.tailscaleProxyConfiguration = nil
        minimuxer.setSocks5Proxy(nil)
        if !ConnectionConfig.shared.useTailscaleTransport {
            minimuxer.setRequiresSocks5Proxy(false)
        }
        let nodeToClose = node
        let taskToCancel = upTask
        let readerToCancel = logReaderTask
        let authToCancel = authSheetTask
        let pipeToClose = logPipe

        node = nil
        upTask = nil
        logReaderTask = nil
        authSheetTask = nil
        logPipe = nil
        cachedLoopback = nil
        authURLPresentationGate.reset()

        taskToCancel?.cancel()
        authToCancel?.cancel()
        readerToCancel?.cancel()
        if let nodeToClose {
            do {
                try await withTimeout(Self.closeTimeout) {
                    try await nodeToClose.close()
                }
            } catch {
                debugLog("[TailscaleNodeManager] Embedded node close reported: \(Self.sanitizedError(error))")
            }
        }
        if let pipeToClose {
            try? pipeToClose.fileHandleForWriting.close()
            try? pipeToClose.fileHandleForReading.close()
        }
    }

    /// Explicit sign-out removes the persistent node identity as well as closing it.
    func signOutAndReset() async {
        await stop()
        do {
            let directory = Self.stateDirectory()
            if FileManager.default.fileExists(atPath: directory.path) {
                try FileManager.default.removeItem(at: directory)
            }
        } catch {
            debugLog("[TailscaleNodeManager] Failed to remove embedded Tailscale state: \(Self.sanitizedError(error))")
        }
    }

    private static func stateDirectory() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("SideStore/tsnet-state", isDirectory: true)
    }

    private func cancelInteractiveLogin(generation: UInt64) async {
        guard lifecycleGeneration == generation else { return }
        let recoveryTask = foregroundRecoveryTask
        recoveryTask?.cancel()
        startupFlight.cancel()
        upTask?.cancel()
        authSheetTask?.cancel()
        lifecycleGeneration &+= 1
        await teardownNode()
        _ = try? await withTimeout(Self.closeTimeout) {
            await self.startupFlight.cancelAndWait()
        }
        if let recoveryTask {
            _ = try? await withTimeout(Self.closeTimeout) {
                _ = await recoveryTask.result
            }
        }
        state = .failed("Authentication was cancelled")
    }

    private static func makeProxyConfiguration(
        from loopback: TailscaleNode.LoopbackConfig
    ) throws -> Socks5ProxyConfiguration {
        guard let separator = loopback.address.lastIndex(of: ":") else {
            throw TailscaleNodeError.invalidLoopbackAddress
        }
        let portString = loopback.address[loopback.address.index(after: separator)...]
        guard let port = UInt16(portString), port > 0 else {
            throw TailscaleNodeError.invalidLoopbackAddress
        }
        let host = String(loopback.address[..<separator]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard host == "127.0.0.1" || host == "::1" else {
            throw TailscaleNodeError.nonLoopbackProxy
        }
        let password = loopback.proxyCredential
        guard !password.isEmpty, password.utf8.count <= 255 else {
            throw TailscaleNodeError.invalidProxyCredentials
        }
        return Socks5ProxyConfiguration(
            address: host,
            port: port,
            username: "tsnet", // TailscaleKit's fixed SOCKS5 username; the password below is runtime-generated.
            password: password
        )
    }

    private static func authURL(from line: String) -> URL? {
        guard let range = line.range(of: "AuthURL is ") else { return nil }
        let rawURL = String(line[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: rawURL),
              url.scheme == "https",
              url.host?.lowercased() == "login.tailscale.com" else {
            return nil
        }
        return url
    }
}

private enum TailscaleNodeError: LocalizedError {
    case nodeReleased
    case noAddress
    case invalidLoopbackAddress
    case invalidProxyCredentials
    case nonLoopbackProxy
    case unsupportedGatewayBackend
    case unsupportedPairingProtocol
    case invalidTargetAddress
    case invalidTargetPort
    case pairingFileUnavailable
    case operationTimedOut
    case backendNotReady(String)
    case foregroundRecoveryFailed(String)

    var errorDescription: String? {
        switch self {
        case .nodeReleased: "Embedded Tailscale stopped before the node could finish starting."
        case .noAddress: "The embedded Tailscale node came up without an IPv4 address."
        case .invalidLoopbackAddress: "TailscaleKit returned an invalid SOCKS5 endpoint."
        case .invalidProxyCredentials: "TailscaleKit returned empty or oversized SOCKS5 credentials."
        case .nonLoopbackProxy: "TailscaleKit returned a non-loopback SOCKS5 endpoint; refusing to send proxy credentials."
        case .unsupportedGatewayBackend: "Embedded Tailscale requires the idevice gateway; other gateway modes remain available without Tailscale."
        case .unsupportedPairingProtocol: "Embedded Tailscale currently requires a Remote Pairing pairing file. Select Remote Pairing in pairing settings."
        case .invalidTargetAddress: "Enter a valid official iPhone Tailscale IPv4 or IPv6 address."
        case .invalidTargetPort: "The configured Remote Pairing port is invalid."
        case .pairingFileUnavailable: "The Remote Pairing file is unavailable; the embedded transport could not resume."
        case .operationTimedOut: "The embedded Tailscale operation timed out."
        case .backendNotReady(let detail): "The embedded Tailscale backend is not ready: \(detail)"
        case .foregroundRecoveryFailed(let reason): "Foreground recovery could not restore the embedded Tailscale transport: \(reason)"
        }
    }
}

@available(iOS 17.0, *)
struct EmbeddedTailscaleControls: View {
    @ObservedObject private var manager = TailscaleNodeManager.shared
    @State private var showResetConfirmation = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Embedded node")
                Spacer()
                Text(manager.state.description)
                    .foregroundColor(.secondary)
            }
            SwiftUI.Button("Authenticate embedded Tailscale node") {
                Task {
                    do { try await manager.authenticate() }
                    catch { debugLog("[ConnectionConfig] Tailscale authorisation failed: \(TailscaleNodeManager.sanitizeLog(error.localizedDescription))") }
                }
            }
            SwiftUI.Button("Reset embedded Tailscale identity", role: .destructive) {
                showResetConfirmation = true
            }
        }
        .confirmationDialog(
            "Reset the embedded Tailscale node identity?",
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            SwiftUI.Button("Reset identity", role: .destructive) {
                Task { await manager.signOutAndReset() }
            }
            SwiftUI.Button("Cancel", role: .cancel) {}
        } message: {
            Text("This signs out and deletes the local embedded node identity. You will need to authenticate it again.")
        }
    }
}

@available(iOS 17.0, *)
struct EmbeddedTailscaleHealthRow: View {
    @ObservedObject private var manager = TailscaleNodeManager.shared
    var body: some View {
        ConfigRow(label: "Embedded Tailscale", value: manager.state.description)
    }
}
#endif
