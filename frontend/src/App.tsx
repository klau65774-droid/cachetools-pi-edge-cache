import { useState } from "react";
import { BenchmarksTab } from "./components/BenchmarksTab";
import { HeaderNav, type TabId } from "./components/HeaderNav";
import { InspectorTab } from "./components/InspectorTab";
import { Pi4BLabTab } from "./components/Pi4BLabTab";
import { SecurityTab } from "./components/SecurityTab";
import { useTheme } from "./hooks/useTheme";

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("inspector");
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="app-shell">
      <HeaderNav activeTab={activeTab} onSelectTab={setActiveTab} theme={theme} onToggleTheme={toggleTheme} />
      <main className="main-content">
        {activeTab === "inspector" ? <InspectorTab /> : null}
        {activeTab === "lab" ? <Pi4BLabTab /> : null}
        {activeTab === "security" ? <SecurityTab /> : null}
        {activeTab === "benchmarks" ? <BenchmarksTab /> : null}
      </main>
    </div>
  );
}

export default App;
