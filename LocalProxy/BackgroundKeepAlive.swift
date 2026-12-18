import AVFoundation

/// Loops an all-zero silent audio buffer so the system treats the app as playing audio in the background. The app is then not suspended after the screen locks or it moves to the background, and the proxy keeps listening.
/// Requires UIBackgroundModes = audio in Info.plist. For personal use only; App Store review will not accept this.
@MainActor
final class BackgroundKeepAlive {
    private(set) var isActive = false
    var onStatusChange: ((String) -> Void)?

    private var engine = AVAudioEngine()
    private var player = AVAudioPlayerNode()
    private var observers: [NSObjectProtocol] = []

    init() {
        let center = NotificationCenter.default
        // Interruptions such as calls or Siri: update the status when the session is interrupted, and restart when the system says it may resume (silent keep-alive always resumes, regardless of the system's recommendation)
        observers.append(center.addObserver(forName: AVAudioSession.didBecomeInactiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isActive else { return }
                self.onStatusChange?("Interrupted by system audio; resumes automatically afterwards")
            }
        })
        observers.append(center.addObserver(forName: AVAudioSession.resumptionRecommendationNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isActive else { return }
                self.restart(reason: "interruption ended")
            }
        })
        // Plugging/unplugging headphones or switching Bluetooth stops the audio engine
        observers.append(center.addObserver(forName: .AVAudioEngineConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isActive else { return }
                self.restart(reason: "audio route change")
            }
        })
        // After the system media services reset, all old engine objects are invalid and must be rebuilt
        observers.append(center.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isActive else { return }
                self.engine = AVAudioEngine()
                self.player = AVAudioPlayerNode()
                self.restart(reason: "media services reset")
            }
        })
    }

    func start() {
        guard !isActive else { return }
        isActive = true
        restart(reason: nil)
    }

    func stop() {
        guard isActive else { return }
        isActive = false
        player.stop()
        engine.stop()
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        onStatusChange?("Off")
    }

    private func restart(reason: String?) {
        do {
            let session = AVAudioSession.sharedInstance()
            // mixWithOthers: neither interrupts nor is interrupted by other apps' audio, and no playback controls appear on the lock screen
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)

            player.stop()
            engine.stop()
            if player.engine == nil {
                engine.attach(player)
            }

            guard let format = AVAudioFormat(standardFormatWithSampleRate: 44_100, channels: 1),
                  let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 44_100)
            else { throw KeepAliveError.bufferCreation }
            buffer.frameLength = buffer.frameCapacity
            if let channel = buffer.floatChannelData?[0] {
                channel.update(repeating: 0, count: Int(buffer.frameLength))
            }

            try engine.connectNode(player, to: engine.mainMixerNode, format: format)
            engine.prepare()
            try engine.start()
            player.scheduleBuffer(buffer, at: nil, options: .loops)
            try player.playAudio()
            onStatusChange?(reason.map { "Running (recovered after \($0))" } ?? "Running")
        } catch {
            onStatusChange?("Failed to start: \(error.localizedDescription)")
        }
    }

    private enum KeepAliveError: LocalizedError {
        case bufferCreation
        var errorDescription: String? { "Could not create the silent audio buffer" }
    }
}
