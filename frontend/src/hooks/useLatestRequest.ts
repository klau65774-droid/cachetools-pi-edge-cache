import { useCallback, useEffect, useRef } from "react";

export function useLatestRequest() {
  const seqRef = useRef(0);
  const ctrlRef = useRef<AbortController | null>(null);

  const run = useCallback(async <T,>(fn: (signal: AbortSignal) => Promise<T>): Promise<T | null> => {
    ctrlRef.current?.abort();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;
    const mySeq = ++seqRef.current;

    try {
      const result = await fn(ctrl.signal);
      if (mySeq !== seqRef.current) return null;
      return result;
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return null;
      }
      if (mySeq !== seqRef.current) return null;
      throw err;
    }
  }, []);

  useEffect(() => {
    return () => {
      ctrlRef.current?.abort();
    };
  }, []);

  return { run };
}
