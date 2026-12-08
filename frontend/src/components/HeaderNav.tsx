import { Cpu, Moon, Sun } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ThemeMode } from "../hooks/useTheme";

export type TabId = "inspector" | "lab" | "security" | "benchmarks";

const TABS: ReadonlyArray<{ id: TabId; label: string }> = [
  { id: "inspector", label: "Inspector" },
  { id: "lab", label: "Pi 4B Lab" },
  { id: "security", label: "Security" },
  { id: "benchmarks", label: "Benchmarks" },
];

interface HeaderNavProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
}

export function HeaderNav({ activeTab, onSelectTab, theme, onToggleTheme }: HeaderNavProps) {
  const listRef = useRef<HTMLDivElement | null>(null);
  const btnRefs = useRef<Record<TabId, HTMLButtonElement | null>>({
    inspector: null,
    lab: null,
    security: null,
    benchmarks: null,
  });
  const [glider, setGlider] = useState<{ x: number; w: number }>({ x: 3, w: 96 });

  const measureGlider = useCallback(() => {
    const container = listRef.current;
    const activeBtn = btnRefs.current[activeTab];
    if (!container || !activeBtn) return;
    const cRect = container.getBoundingClientRect();
    const bRect = activeBtn.getBoundingClientRect();
    if (bRect.width > 0) {
      setGlider({
        x: Math.round((bRect.left - cRect.left - container.clientLeft) * 100) / 100,
        w: Math.round(bRect.width * 100) / 100,
      });
    } else {
      const idx = TABS.findIndex((t) => t.id === activeTab);
      const fallbackW = container.clientWidth > 0 ? (container.clientWidth - 6) / TABS.length : 96;
      setGlider({ x: 3 + idx * fallbackW, w: fallbackW });
    }
  }, [activeTab]);

  useLayoutEffect(() => {
    measureGlider();
  }, [measureGlider]);

  useEffect(() => {
    const container = listRef.current;
    if (!container) return;
    const obs = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(measureGlider);
    obs?.observe(container);
    window.addEventListener("resize", measureGlider);
    return () => {
      obs?.disconnect();
      window.removeEventListener("resize", measureGlider);
    };
  }, [measureGlider]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.findIndex((t) => t.id === activeTab);
    let nextIdx = idx;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % TABS.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = TABS.length - 1;
    else return;
    e.preventDefault();
    const target = TABS[nextIdx];
    onSelectTab(target.id);
    btnRefs.current[target.id]?.focus();
  };

  return (
    <header className="top-bar">
      <div className="top-bar-inner">
        <div className="brand-group">
          <span className="brand-mark" aria-hidden="true">
            <Cpu size={16} />
          </span>
          <h1 className="brand-title">Pi Edge Cache</h1>
        </div>

        <div
          ref={listRef}
          className="segmented-tabs"
          role="tablist"
          aria-label="Console views"
          onKeyDown={handleKeyDown}
        >
          <span
            className="tab-glider"
            aria-hidden="true"
            style={{
              width: `${glider.w}px`,
              transform: `translate3d(${glider.x}px, 0, 0)`,
            }}
          />
          {TABS.map((tab) => {
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  btnRefs.current[tab.id] = el;
                }}
                type="button"
                role="tab"
                id={`tab-${tab.id}`}
                aria-selected={selected}
                tabIndex={selected ? 0 : -1}
                className="tab-btn"
                onClick={() => onSelectTab(tab.id)}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          >
            <span className="icon-slot" aria-hidden="true">
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </span>
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
