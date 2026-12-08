import { RotateCcw, Trash2 } from "lucide-react";
import { useState } from "react";

interface ConfirmClearControlProps {
  onConfirmClear: () => void;
  onUndo?: () => void;
  canUndo?: boolean;
}

export function ConfirmClearControl({ onConfirmClear, onUndo, canUndo = false }: ConfirmClearControlProps) {
  const [armed, setArmed] = useState(false);

  if (armed) {
    return (
      <div style={{ display: "inline-flex", gap: "6px" }}>
        <button
          type="button"
          className="secondary-btn"
          style={{ color: "var(--status-fail)" }}
          onClick={() => {
            onConfirmClear();
            setArmed(false);
          }}
        >
          Confirm clear
        </button>
        <button type="button" className="secondary-btn" onClick={() => setArmed(false)}>
          Cancel
        </button>
      </div>
    );
  }

  return (
    <div style={{ display: "inline-flex", gap: "6px" }}>
      {canUndo && onUndo ? (
        <button type="button" className="secondary-btn" onClick={onUndo}>
          <RotateCcw size={14} aria-hidden="true" />
          <span>Undo</span>
        </button>
      ) : null}
      <button type="button" className="secondary-btn" onClick={() => setArmed(true)}>
        <Trash2 size={14} aria-hidden="true" />
        <span>Clear</span>
      </button>
    </div>
  );
}
