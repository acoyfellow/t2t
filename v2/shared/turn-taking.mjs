const CONTINUATION_RE = /\b(and|but|so|um|uh|umm|uhh|like|or|because|well|if|when|that|to|the|a|an|for|with|about)\s*[,…]?$/i;
const COMPLETE_RE = /[.?!]\s*$/;

export function computeEndpointDelayMs(interimTranscript, overrides = {}) {
  const fastMs = overrides.completeMs ?? 350;
  const holdMs = overrides.continuationMs ?? 1600;
  const neutralMs = overrides.neutralMs ?? 700;
  const text = (interimTranscript ?? '').trim();
  if (!text) return neutralMs;
  if (CONTINUATION_RE.test(text)) return holdMs;
  if (COMPLETE_RE.test(text) && text.split(/\s+/).length >= 2) return fastMs;
  return neutralMs;
}

export function createAmbientState(latchDurationMs = 45_000, wakeWords = ['t2t', 'blue']) {
  return {
    mode: 'standby',
    activeUntilMs: 0,
    activeAgent: 't2t',
    joinedAgents: [],
    latchDurationMs,
    wakeWords,
  };
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function stepAmbient(state, transcript, now = Date.now()) {
  const text = (transcript ?? '').trim();
  if (!text) return { next: state, action: 'ignore', chime: 'none' };

  const currentMode = state.mode === 'active' && now > state.activeUntilMs ? 'standby' : state.mode;
  const wakeGroup = (state.wakeWords?.length ? state.wakeWords : ['t2t', 'blue']).map(escapeRegExp).join('|');
  const wakePrefix = new RegExp(`^(?:hey\\s+|ok\\s+)?(?:${wakeGroup})[,:\\s]+`, 'i');
  const muteCmd = new RegExp(`^(?:hey\\s+)?(?:${wakeGroup})[,:\\s]+(?:standby|quiet|focus|mute)\\b`, 'i');
  const resumeCmd = new RegExp(`^(?:hey\\s+)?(?:${wakeGroup})[,:\\s]+(?:i'?m\\s+back|resume|unmute|wake)\\b`, 'i');
  const joinCmd = new RegExp(`^(?:hey\\s+)?(?:${wakeGroup})[,:\\s]+(?:pull|add|bring)\\s+([a-z0-9_-]+)\\s+(?:in|into)`, 'i');
  const dropCmd = /^(?:thanks?\s+)?([a-z0-9_-]+)[,\s]+(?:you\s+can\s+drop|drop\s+off|leave)\b/i;

  if (muteCmd.test(text)) {
    return { next: { ...state, mode: 'muted', activeUntilMs: 0 }, action: 'mode_change', chime: 'none' };
  }
  if (resumeCmd.test(text)) {
    return {
      next: { ...state, mode: 'active', activeUntilMs: now + state.latchDurationMs, activeAgent: 't2t' },
      action: 'mode_change',
      chime: 'whisper',
    };
  }

  const joinMatch = text.match(joinCmd);
  if (joinMatch) {
    const agent = joinMatch[1].toLowerCase();
    const joinedAgents = state.joinedAgents.includes(agent) ? state.joinedAgents : [...state.joinedAgents, agent];
    return {
      next: { ...state, mode: 'active', activeUntilMs: now + state.latchDurationMs, activeAgent: agent, joinedAgents },
      action: 'join_agent',
      targetAgent: agent,
      chime: 'join',
    };
  }

  const dropMatch = text.match(dropCmd);
  if (dropMatch) {
    const agent = dropMatch[1].toLowerCase();
    if (state.joinedAgents.includes(agent)) {
      const joinedAgents = state.joinedAgents.filter((name) => name !== agent);
      return {
        next: { ...state, mode: currentMode, joinedAgents, activeAgent: state.activeAgent === agent ? 't2t' : state.activeAgent },
        action: 'leave_agent',
        targetAgent: agent,
        chime: 'leave',
      };
    }
  }

  if (currentMode === 'muted') {
    return { next: { ...state, mode: 'muted' }, action: 'ignore', chime: 'none' };
  }

  if (wakePrefix.test(text)) {
    const cleanedText = text.replace(wakePrefix, '').trim();
    return {
      next: { ...state, mode: 'active', activeUntilMs: now + state.latchDurationMs },
      action: cleanedText ? 'respond' : 'mode_change',
      targetAgent: state.activeAgent,
      cleanedText,
      chime: 'none',
    };
  }

  if (currentMode === 'active') {
    return {
      next: { ...state, mode: 'active', activeUntilMs: now + state.latchDurationMs },
      action: 'respond',
      targetAgent: state.activeAgent,
      cleanedText: text,
      chime: 'none',
    };
  }

  return { next: { ...state, mode: 'standby' }, action: 'ignore', chime: 'none' };
}
