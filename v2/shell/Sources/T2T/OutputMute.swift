import CoreAudio
import Foundation

/// Mutes the default output while the user is talking so speaker audio does not bleed into the mic.
///
/// Bluetooth outputs are never muted. Opening a Bluetooth headset mic (AirPods, etc.) moves the
/// headset from A2DP to HFP; when capture stops, macOS moves it back to A2DP and restores the
/// mute state it had saved for the A2DP route. An unmute sent while HFP was active is therefore
/// lost and the headset stays silent (seen live: muted 14:02:58, unmuted 14:03:02, re-muted by
/// coreaudiod at 14:03:04 on the A2DP switch-back). Headsets also cannot leak speaker audio into
/// the mic, so the mute has no benefit there.
@MainActor
final class OutputMute {
    private var mutedUID: String?
    private var generation = 0

    var enabled: Bool {
        get { UserDefaults.standard.object(forKey: "muteWhileTalking") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "muteWhileTalking") }
    }

    /// Returns a short note for the log when the output was left alone or muted.
    @discardableResult
    func begin() -> String? {
        generation += 1
        guard enabled, mutedUID == nil, let device = OutputMute.defaultOutput() else { return nil }
        if OutputMute.isBluetooth(device) {
            return "output mute skipped: bluetooth output [\(OutputMute.name(device))]"
        }
        guard OutputMute.muted(device) == false, let uid = OutputMute.uid(device) else { return nil }
        if OutputMute.setMuted(device, true) {
            mutedUID = uid
            return "output muted [\(OutputMute.name(device))]"
        }
        return nil
    }

    func end() {
        guard let uid = mutedUID else { return }
        mutedUID = nil
        OutputMute.unmute(uid: uid)
        // Route changes can restore a saved mute shortly after release; re-assert once.
        let current = generation
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            MainActor.assumeIsolated {
                guard let self, self.generation == current, self.mutedUID == nil else { return }
                OutputMute.unmute(uid: uid)
            }
        }
    }

    // MARK: CoreAudio helpers

    static func unmute(uid: String) {
        for device in devices(withUID: uid) where muted(device) == true {
            _ = setMuted(device, false)
        }
    }

    static func defaultOutput() -> AudioDeviceID? {
        var device = AudioDeviceID(0)
        var size = UInt32(MemoryLayout<AudioDeviceID>.size)
        var address = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultOutputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let status = AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size, &device)
        return status == noErr && device != 0 ? device : nil
    }

    static func isBluetooth(_ device: AudioDeviceID) -> Bool {
        var address = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyTransportType,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var transport = UInt32(0)
        var size = UInt32(MemoryLayout<UInt32>.size)
        guard AudioObjectGetPropertyData(device, &address, 0, nil, &size, &transport) == noErr else { return false }
        return transport == kAudioDeviceTransportTypeBluetooth || transport == kAudioDeviceTransportTypeBluetoothLE
    }

    static func uid(_ device: AudioDeviceID) -> String? {
        stringProperty(device, kAudioDevicePropertyDeviceUID)
    }

    static func name(_ device: AudioDeviceID) -> String {
        stringProperty(device, kAudioObjectPropertyName) ?? "\(device)"
    }

    private static func stringProperty(_ device: AudioDeviceID, _ selector: AudioObjectPropertySelector) -> String? {
        var address = AudioObjectPropertyAddress(mSelector: selector, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
        var value: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
        guard AudioObjectGetPropertyData(device, &address, 0, nil, &size, &value) == noErr, let value else { return nil }
        return value.takeRetainedValue() as String
    }

    static func devices(withUID uid: String) -> [AudioDeviceID] {
        var address = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDevices,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var size = UInt32(0)
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size) == noErr else { return [] }
        var ids = [AudioDeviceID](repeating: 0, count: Int(size) / MemoryLayout<AudioDeviceID>.size)
        guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size, &ids) == noErr else { return [] }
        return ids.filter { self.uid($0) == uid }
    }

    private static func muteAddress() -> AudioObjectPropertyAddress {
        AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyMute, mScope: kAudioDevicePropertyScopeOutput, mElement: kAudioObjectPropertyElementMain)
    }

    static func muted(_ device: AudioDeviceID) -> Bool? {
        var address = muteAddress()
        var value = UInt32(0)
        var size = UInt32(MemoryLayout<UInt32>.size)
        guard AudioObjectGetPropertyData(device, &address, 0, nil, &size, &value) == noErr else { return nil }
        return value != 0
    }

    static func setMuted(_ device: AudioDeviceID, _ mute: Bool) -> Bool {
        var address = muteAddress()
        var value = UInt32(mute ? 1 : 0)
        return AudioObjectSetPropertyData(device, &address, 0, nil, UInt32(MemoryLayout<UInt32>.size), &value) == noErr
    }
}
