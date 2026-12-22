import CoreAudio
func prop<T>(_ id: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope = kAudioObjectPropertyScopeGlobal, _ def: T) -> T {
  var a = AudioObjectPropertyAddress(mSelector: sel, mScope: scope, mElement: kAudioObjectPropertyElementMain)
  var v = def; var s = UInt32(MemoryLayout<T>.size)
  _ = AudioObjectGetPropertyData(id, &a, 0, nil, &s, &v); return v }
var a = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDevices, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
var size: UInt32 = 0
AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &a, 0, nil, &size)
var ids = [AudioDeviceID](repeating: 0, count: Int(size) / 4)
AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &a, 0, nil, &size, &ids)
let defOut: AudioDeviceID = prop(AudioObjectID(kAudioObjectSystemObject), kAudioHardwarePropertyDefaultOutputDevice, kAudioObjectPropertyScopeGlobal, AudioDeviceID(0))
let defIn: AudioDeviceID = prop(AudioObjectID(kAudioObjectSystemObject), kAudioHardwarePropertyDefaultInputDevice, kAudioObjectPropertyScopeGlobal, AudioDeviceID(0))
for id in ids {
  let name: CFString = prop(id, kAudioObjectPropertyName, kAudioObjectPropertyScopeGlobal, "" as CFString)
  let rate: Float64 = prop(id, kAudioDevicePropertyNominalSampleRate, kAudioObjectPropertyScopeGlobal, 0)
  let mute: UInt32 = prop(id, kAudioDevicePropertyMute, kAudioDevicePropertyScopeOutput, 99)
  print(id, name, "rate=\(rate)", "outMute=\(mute)", id == defOut ? "DEFAULT_OUT" : "", id == defIn ? "DEFAULT_IN" : "")
}
