import { useCallback, useEffect, useRef, useState } from "react";

export function useLatestRequest() {
  const ctrlRef = useRef<AbortController | null>(null);
  const [loading, setLoading] = useState(false);

  const abortActive = useCallback(() => {
    ctrlRef.current?.abort();
    ctrlRef.current = null;
  }, []);

  const cancel = useCallback(() => {
    abortActive();
    setLoading(false);
  }, [abortActive]);

  const run = useCallback(async <T,>(
    request: (signal: AbortSignal) => Promise<T>,
    onResult: (value: T) => void,
    onError: (error: unknown) => void,
  ): Promise<void> => {
    abortActive();
    const ctrl = new AbortController();
    ctrlRef.current = ctrl;
    setLoading(true);

    try {
      const result = await request(ctrl.signal);
      if (!ctrl.signal.aborted) onResult(result);
    } catch (err) {
      if (!ctrl.signal.aborted) onError(err);
    } finally {
      if (ctrlRef.current === ctrl) {
        ctrlRef.current = null;
        setLoading(false);
      }
    }
  }, [abortActive]);

  useEffect(() => abortActive, [abortActive]);

  return { run, cancel, loading };
}
