import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

interface CopyButtonProps {
  text: string;
  label?: string;
}

export function CopyButton({ text, label = "Copy" }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const id = window.setTimeout(() => setCopied(false), 1400);
    return () => window.clearTimeout(id);
  }, [copied]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      className="secondary-btn"
      onClick={handleCopy}
      aria-label={copied ? "Copied to clipboard" : label}
    >
      <span className="icon-slot" aria-hidden="true">
        {copied ? <Check size={14} /> : <Copy size={14} />}
      </span>
      <span>{copied ? "Copied" : label}</span>
    </button>
  );
}
