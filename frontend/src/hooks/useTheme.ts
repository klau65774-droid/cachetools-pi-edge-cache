import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

export type ThemeMode = "light" | "dark";
const STORAGE_KEY = "pi-edge-cache-theme";

function readInitialTheme(): ThemeMode {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.dataset.theme;
    if (attr === "light" || attr === "dark") return attr;
  }
  return "dark";
}

export function useTheme(): { theme: ThemeMode; toggleTheme: () => void } {
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const hasOverride = useRef(
    typeof document !== "undefined" && document.documentElement.hasAttribute("data-theme-override"),
  );

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    if (!hasOverride.current) return;
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // ignore storage failure in private browsing
    }
  }, [theme]);

  useEffect(() => {
    const preference = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!preference) return;
    const update = () => {
      if (!hasOverride.current) setTheme(preference.matches ? "dark" : "light");
    };
    update();
    preference.addEventListener("change", update);
    return () => preference.removeEventListener("change", update);
  }, []);

  const toggleTheme = useCallback(() => {
    hasOverride.current = true;
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  return { theme, toggleTheme };
}
