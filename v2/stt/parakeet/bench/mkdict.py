import json, subprocess, os
S = [
 ('short', "Deploy the worker and check the p95 latency."),
 ('short', "Open a pull request against main and run the typecheck."),
 ('short', "The Durable Object keeps the WebSocket open."),
 ('short', "Restart the server, the overlay is not showing."),
 ('short', "Move the token into the gateway and rotate it tomorrow."),
 ('short', "Did the kernel panic come from the driver or from the firmware?"),
 ('long', "Okay so here is the plan for today. First we pull the latest changes from GitHub and run the full test suite. If anything fails we fix it before touching the deploy script. Then we push the build to staging, watch the error rate for ten minutes, and only after that do we promote it to production. Ping me when it is done."),
 ('long', "The problem is coming from the kernel, not from the application. When the machine wakes from sleep the audio device changes its sample rate, the capture session keeps running with the old format, and every buffer after that is resampled incorrectly. We need to listen for the configuration change notification and rebuild the session."),
 ('long', "Write a short summary of the incident for the team. Start with the impact, about forty minutes of elevated latency for users in Europe. Then the cause, a bad cache configuration that shipped on Tuesday. Then the fix and what we are changing so it does not happen again, including a new alert on the cache hit ratio."),
 ('long', "I want the dashboard to show three things on one screen. The number of active sessions, the median and ninety fifth percentile response time, and a list of the last ten errors with links to the logs. Keep it simple, no charts we do not need, and make sure it loads in under a second on a slow connection."),
]
out = []
voices = ['Samantha', 'Daniel']
for i, (kind, text) in enumerate(S):
    v = voices[i % 2]
    name = f'dict-{kind}-{i:02d}'
    subprocess.run(['say', '-v', v, '-r', '185' if kind == 'short' else '145', '-o', f'/tmp/{name}.aiff', text], check=True)
    subprocess.run(['afconvert', '-f', 'WAVE', '-d', 'LEF32@16000', '-c', '1', f'/tmp/{name}.aiff', f'corpus-dict/{name}.wav'], check=True)
    os.remove(f'/tmp/{name}.aiff')
    secs = os.path.getsize(f'corpus-dict/{name}.wav') / 64000
    out.append({'id': name, 'kind': kind, 'secs': round(secs, 2), 'ref': text, 'voice': v})
json.dump(out, open('corpus-dict/dict.json', 'w'), indent=1)
print([(o['id'], o['secs']) for o in out])
