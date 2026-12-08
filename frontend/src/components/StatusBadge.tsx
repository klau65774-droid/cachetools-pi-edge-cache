interface StatusBadgeProps {
  status: string;
}

export function StatusBadge({ status }: StatusBadgeProps) {
  const upper = status.toUpperCase();
  let cls = "status-pill status-warn";
  if (
    upper === "PASSED" ||
    upper === "PASS" ||
    upper === "NOMINAL" ||
    upper === "EVALUATED" ||
    upper === "VERIFIED" ||
    upper === "ADMITTED"
  ) {
    cls = "status-pill status-pass";
  } else if (
    upper === "FAILED" ||
    upper === "BLOCKED" ||
    upper === "VULNERABLE" ||
    upper === "BLOCK" ||
    upper === "CRITICAL" ||
    upper === "TAMPERED" ||
    upper === "STALE" ||
    upper === "UNAVAILABLE" ||
    upper === "REJECTED"
  ) {
    cls = "status-pill status-fail";
  }
  return <span className={cls}>{upper}</span>;
}
