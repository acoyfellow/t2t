import CoreAudio
var a = AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyMute, mScope: kAudioDevicePropertyScopeOutput, mElement: kAudioObjectPropertyElementMain)
var v = UInt32(0)
let id = AudioDeviceID(UInt32(CommandLine.arguments[1])!)
print(AudioObjectSetPropertyData(id, &a, 0, nil, 4, &v))
