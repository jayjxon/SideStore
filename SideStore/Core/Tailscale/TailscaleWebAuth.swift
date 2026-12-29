#if os(iOS)
// Adapted from indiagrams/tunnelless; MIT license text is in THIRD_PARTY_NOTICES.md.
import AuthenticationServices
import Foundation
import UIKit

/// Presents Tailscale's interactive authorisation in an in-app sheet. Tailscale
/// does not redirect to an app callback URL, so node startup dismisses the sheet.
@MainActor
enum TailscaleWebAuth {
    enum Outcome: Equatable {
        case completed
        case cancelled
        case failed
        case failedToPresent
    }

    static func present(url: URL, dismissWhen upTask: Task<String, Error>?) async -> Outcome {
        guard let scene = activeScene() else { return .failedToPresent }
        let presenter = ScenePresenter(scene: scene)
        let state = LoginState(presenter: presenter)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                state.begin(continuation: continuation, url: url, upTask: upTask)
            }
        } onCancel: {
            Task { @MainActor in
                state.cancel()
            }
        }
    }

    private static func activeScene() -> UIWindowScene? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.first { $0.activationState == .foregroundActive }
            ?? scenes.first { $0.activationState == .foregroundInactive }
            ?? scenes.first
    }

    // Keep the ObjC completion handler nonisolated. ASWebAuthenticationSession
    // may invoke it off-main; the state transition is explicitly hopped to MainActor.
    private nonisolated static func makeSession(
        url: URL,
        state: LoginState
    ) -> ASWebAuthenticationSession {
        ASWebAuthenticationSession(url: url, callbackURLScheme: nil) { _, error in
            let wasCancelled =
                (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
            Task { @MainActor in
                if state.autoDismissed {
                    state.finish(.completed)
                } else if wasCancelled {
                    state.finish(.cancelled)
                } else if error != nil {
                    state.finish(.failed)
                } else {
                    // Tailscale does not use a callback URL; a nil error without
                    // auto-dismissal still means the sheet ended unexpectedly.
                    state.finish(.failed)
                }
            }
        }
    }

    @MainActor
    private final class LoginState {
        private var continuation: CheckedContinuation<Outcome, Never>?
        private var session: ASWebAuthenticationSession?
        private var watcher: Task<Void, Never>?
        var autoDismissed = false
        // The session keeps this provider weakly; retain it for the sheet lifetime.
        let presenter: ScenePresenter

        init(presenter: ScenePresenter) {
            self.presenter = presenter
        }

        func begin(
            continuation: CheckedContinuation<Outcome, Never>,
            url: URL,
            upTask: Task<String, Error>?
        ) {
            guard self.continuation == nil else {
                continuation.resume(returning: .failed)
                return
            }
            if Task.isCancelled {
                continuation.resume(returning: .cancelled)
                return
            }
            self.continuation = continuation
            guard let upTask else {
                finish(.failedToPresent)
                return
            }

            let session = TailscaleWebAuth.makeSession(url: url, state: self)
            self.session = session
            session.presentationContextProvider = presenter
            session.prefersEphemeralWebBrowserSession = false
            guard session.start() else {
                finish(.failedToPresent)
                return
            }

            watcher = Task { @MainActor [weak self] in
                do {
                    _ = try await upTask.value
                    guard let self, !Task.isCancelled else { return }
                    self.autoDismissed = true
                    self.finish(.completed)
                } catch is CancellationError {
                    guard let self else { return }
                    self.finish(.cancelled)
                } catch {
                    guard let self, !Task.isCancelled else { return }
                    self.finish(.failed)
                }
            }
        }

        func cancel() {
            finish(.cancelled)
        }

        func finish(_ outcome: Outcome) {
            guard let continuation else { return }
            self.continuation = nil
            let activeSession = session
            session = nil
            watcher?.cancel()
            watcher = nil
            activeSession?.cancel()
            continuation.resume(returning: outcome)
        }
    }

    private final class ScenePresenter: NSObject, ASWebAuthenticationPresentationContextProviding {
        let scene: UIWindowScene
        init(scene: UIWindowScene) { self.scene = scene }
        func presentationAnchor(for _: ASWebAuthenticationSession) -> ASPresentationAnchor {
            scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first ?? ASPresentationAnchor()
        }
    }
}
#endif
