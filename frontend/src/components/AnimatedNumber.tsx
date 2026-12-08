import { useAnimatedNumber } from "../hooks/useAnimatedNumber";

interface AnimatedNumberProps {
  value: number;
  decimals?: number;
  suffix?: string;
}

export function AnimatedNumber({ value, decimals = 0, suffix = "" }: AnimatedNumberProps) {
  const animated = useAnimatedNumber(value);
  return (
    <>
      {animated.toFixed(decimals)}
      {suffix}
    </>
  );
}
