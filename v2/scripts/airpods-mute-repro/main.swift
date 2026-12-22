import AVFoundation
import CoreAudio
import Foundation

// AirPods dictation repro: drives T2T's real OutputMute.swift exactly like App.holdStarted/holdStopped,
// with the same AVCaptureSession settings as Dictation.beginCapture, then watches the headset mute
// state through the HFP -> A2DP switch-back.

func hProp<T>(_ id: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope, _ def: T) -> (T, OSStatus) {
    var a = AudioObjectPropertyAddress(mSelector: sel, mScope: scope, mElement: kAudioObjectPropertyElementMain)
    var v = def
    var s = UInt32(MemoryLayout<T>.size)
    let st = AudioObjectGetPropertyData(id, &a, 0, nil, &s, &v)
    return (v, st)
}
func hDevices() -> [AudioDeviceID] {
    var a = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDevices, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
    var size: UInt32 = 0
    AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &a, 0, nil, &size)
    var ids = [AudioDeviceID](repeating: 0, count: Int(size) / 4)
    AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &a, 0, nil, &size, &ids)
    return ids
}
func hString(_ id: AudioDeviceID, _ sel: AudioObjectPropertySelector) -> String {
    var a = AudioObjectPropertyAddress(mSelector: sel, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
    var v: Unmanaged<CFString>?
    var s = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
    guard AudioObjectGetPropertyData(id, &a, 0, nil, &s, &v) == noErr, let v else { return "" }
    return v.takeRetainedValue() as String
}
func hDefaultOut() -> AudioDeviceID { hProp(AudioObjectID(kAudioObjectSystemObject), kAudioHardwarePropertyDefaultOutputDevice, kAudioObjectPropertyScopeGlobal, AudioDeviceID(0)).0 }
let outUID = hString(hDefaultOut(), kAudioDevicePropertyDeviceUID)
let outName = hString(hDefaultOut(), kAudioObjectPropertyName)
func hHeadsetMute() -> String {
    // Every device sharing the default output's UID (A2DP and HFP faces of the headset).
    hDevices().filter { hString($0, kAudioDevicePropertyDeviceUID) == outUID }.map { id -> String in
        let (m, st) = hProp(id, kAudioDevicePropertyMute, kAudioDevicePropertyScopeOutput, UInt32(99))
        let rate = hProp(id, kAudioDevicePropertyNominalSampleRate, kAudioObjectPropertyScopeGlobal, Float64(0)).0
        return "\(id)@\(Int(rate))=\(st == noErr ? String(m) : "n/a")"
    }.joined(separator: ",")
}
func hAnyMuted() -> Bool {
    hDevices().filter { hString($0, kAudioDevicePropertyDeviceUID) == outUID }.contains {
        let (m, st) = hProp($0, kAudioDevicePropertyMute, kAudioDevicePropertyScopeOutput, UInt32(0)); return st == noErr && m == 1
    }
}
func hRestore() {
    for id in hDevices() where hString(id, kAudioDevicePropertyDeviceUID) == outUID {
        var a = AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyMute, mScope: kAudioDevicePropertyScopeOutput, mElement: kAudioObjectPropertyElementMain)
        var v = UInt32(0)
        AudioObjectSetPropertyData(id, &a, 0, nil, 4, &v)
    }
}

final class Sink: NSObject, AVCaptureAudioDataOutputSampleBufferDelegate, @unchecked Sendable {
    let lock = NSLock()
    var buffers = 0, frames = 0, rate = 0.0, firstAt: Double = -1, gaps = 0, peak: Float = 0
    var lastEnd: CMTime = .invalid
    let t0 = CFAbsoluteTimeGetCurrent()
    func captureOutput(_ o: AVCaptureOutput, didOutput sb: CMSampleBuffer, from c: AVCaptureConnection) {
        let n = CMSampleBufferGetNumSamples(sb)
        let pts = CMSampleBufferGetPresentationTimeStamp(sb)
        var r = 0.0
        if let d = CMSampleBufferGetFormatDescription(sb), let asbd = CMAudioFormatDescriptionGetStreamBasicDescription(d) { r = asbd.pointee.mSampleRate }
        var p: Float = 0
        if let block = CMSampleBufferGetDataBuffer(sb) {
            var len = 0; var ptr: UnsafeMutablePointer<Int8>?
            if CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &len, dataPointerOut: &ptr) == kCMBlockBufferNoErr, let ptr {
                ptr.withMemoryRebound(to: Float.self, capacity: len / 4) { f in for i in 0..<(len / 4) { p = max(p, abs(f[i])) } }
            }
        }
        lock.withLock {
            if firstAt < 0 { firstAt = CFAbsoluteTimeGetCurrent() - t0 }
            if lastEnd.isValid && CMTimeGetSeconds(CMTimeSubtract(pts, lastEnd)) > 0.03 { gaps += 1 }
            lastEnd = CMTimeAdd(pts, CMTime(value: CMTimeValue(n), timescale: CMTimeScale(r > 0 ? r : 16000)))
            buffers += 1; frames += n; rate = r; peak = max(peak, p)
        }
    }
}

let label = CommandLine.arguments.dropFirst().first ?? "run"
print("[\(label)] output=\(outName) uid=\(outUID) before mute: \(hHeadsetMute())")
setvbuf(stdout, nil, _IONBF, 0)
let mute = OutputMute()
let t0 = CFAbsoluteTimeGetCurrent()
func stamp() -> String { String(format: "%5.2fs", CFAbsoluteTimeGetCurrent() - t0) }

MainActor.assumeIsolated {
    print("[\(label)] \(stamp()) hold start: begin() -> \(String(describing: mute.begin())) mute: \(hHeadsetMute())")
}
setvbuf(stdout, nil, _IONBF, 0)
let inDev: AudioDeviceID = hProp(AudioObjectID(kAudioObjectSystemObject), kAudioHardwarePropertyDefaultInputDevice, kAudioObjectPropertyScopeGlobal, AudioDeviceID(0)).0
let inName = hString(inDev, kAudioObjectPropertyName)
let counter = Sink()
var procID: AudioDeviceIOProcID?
let ioq = DispatchQueue(label: "io")
let cst = AudioDeviceCreateIOProcIDWithBlock(&procID, inDev, ioq) { @Sendable _, inData, _, _, _ in
    let n = Int(inData.pointee.mBuffers.mDataByteSize) / 4
    counter.lock.withLock { if counter.firstAt < 0 { counter.firstAt = CFAbsoluteTimeGetCurrent() - counter.t0 }; counter.buffers += 1; counter.frames += n }
}
let sst = AudioDeviceStart(inDev, procID)
counter.rate = hProp(inDev, kAudioDevicePropertyNominalSampleRate, kAudioObjectPropertyScopeGlobal, Float64(0)).0
print("[\(label)] \(stamp()) HAL input IO started on [\(inName)] create=\(cst) start=\(sst) mute: \(hHeadsetMute())")
RunLoop.main.run(until: Date().addingTimeInterval(4))
AudioDeviceStop(inDev, procID)
if let procID { AudioDeviceDestroyIOProcID(inDev, procID) }
let dev = (localizedName: inName, x: 0)
let sink = counter
MainActor.assumeIsolated { mute.end() }
print("[\(label)] \(stamp()) hold stop: end() mute: \(hHeadsetMute())")
var stuck = false
for _ in 0..<16 {
    RunLoop.main.run(until: Date().addingTimeInterval(0.5))
    print("[\(label)] \(stamp()) mute: \(hHeadsetMute())")
}
stuck = hAnyMuted()
sink.lock.withLock {
    print(String(format: "[\(label)] CAPTURE input=%@ buffers=%d frames=%d rate=%.0f firstBuffer=%.0fms ptsGaps=%d peak=%.4f",
                 dev.localizedName, sink.buffers, sink.frames, sink.rate, sink.firstAt * 1000, sink.gaps, sink.peak))
}
print("[\(label)] RESULT headset_muted_after_release=\(stuck)")
if stuck { hRestore(); print("[\(label)] restored unmute: \(hHeadsetMute())") }
