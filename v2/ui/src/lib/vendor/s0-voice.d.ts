export function speak(
  text: string,
  opts?: { rate?: number; gain?: number; warmth?: number; onStart?: (e: { firstChunkMs: number }) => void },
): Promise<{ completed: boolean; unspoken?: string[]; firstChunkMs?: number | null; seconds?: number }>;
export function stop(): void;
