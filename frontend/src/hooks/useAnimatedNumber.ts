import { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "./useReducedMotion";

export function useAnimatedNumber(target: number, durationMs = 220): number {
  const reduced = useReducedMotion();
  const [value, setValue] = useState(target);
  const valueRef = useRef(target);

  useEffect(() => {
    if (reduced || !Number.isFinite(target)) {
      valueRef.current = target;
      setValue(target);
      return;
    }
    const startVal = valueRef.current;
    if (startVal === target) return;
    const startTs = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const t = Math.min(1, (now - startTs) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      const next = startVal + (target - startVal) * eased;
      valueRef.current = next;
      setValue(next);
      if (t < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        valueRef.current = target;
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [target, durationMs, reduced]);

  return value;
}
