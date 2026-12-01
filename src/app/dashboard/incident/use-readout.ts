import { useCallback, useEffect, useRef, useState } from "react";
import type { LifeSavingAction } from "@/lib/emergency-intake/schemas";

export type ReadoutState = "idle" | "loading" | "playing" | "unavailable";

/**
 * Plays the spoken version of an action. Web Audio is used so the clip never
 * needs a blob: URL, which the content security policy does not allow.
 */
export function useReadout() {
  const [state, setState] = useState<ReadoutState>("idle");
  const context = useRef<AudioContext | null>(null);
  const source = useRef<AudioBufferSourceNode | null>(null);
  /** Bumped on every play or stop, so a slow earlier request cannot start late. */
  const turn = useRef(0);

  const silence = useCallback(() => {
    turn.current += 1;
    source.current?.stop();
    source.current = null;
  }, []);

  const stop = useCallback(() => {
    silence();
    setState("idle");
  }, [silence]);

  /** Call from a user gesture, or the browser keeps audio suspended. */
  const unlock = useCallback(() => {
    if (typeof AudioContext === "undefined") return;
    context.current ??= new AudioContext();
    void context.current.resume();
  }, []);

  const play = useCallback(
    async (action: LifeSavingAction) => {
      silence();
      unlock();
      const mine = turn.current;
      setState("loading");
      try {
        const response = await fetch("/api/emergency-intake/voice", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(action),
        });
        const audio = context.current;
        if (!response.ok || !audio) throw new Error("Voice readout unavailable");
        const buffer = await audio.decodeAudioData(await response.arrayBuffer());
        if (mine !== turn.current) return;
        const node = audio.createBufferSource();
        node.buffer = buffer;
        node.connect(audio.destination);
        node.onended = () => {
          if (mine === turn.current) setState("idle");
        };
        node.start();
        source.current = node;
        setState("playing");
      } catch {
        if (mine === turn.current) setState("unavailable");
      }
    },
    [silence, unlock],
  );

  useEffect(
    () => () => {
      silence();
      void context.current?.close();
      context.current = null;
    },
    [silence],
  );

  return { state, play, stop, unlock };
}
