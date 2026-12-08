import { useEffect } from "react";

import { CommandPalette } from "../components/layout/CommandPalette";
import { Sidebar } from "../components/layout/Sidebar";
import { StatusBar } from "../components/layout/StatusBar";
import { TopBar } from "../components/layout/TopBar";
import { Toaster } from "../components/shared/Toaster";
import { DashboardView } from "../features/dashboard/DashboardView";
import { FirewallDialogs } from "../features/firewall/FirewallDialogs";
import { FirewallView } from "../features/firewall/FirewallView";
import { NetworkView } from "../features/network/NetworkView";
import { PlannedView } from "../features/planned/PlannedView";
import { PortsView } from "../features/ports/PortsView";
import { PrivacyView } from "../features/privacy/PrivacyView";
import { ProcessesView } from "../features/processes/ProcessesView";
import { SecurityView } from "../features/security/SecurityView";
import { SettingsView } from "../features/settings/SettingsView";
import { TimelineView } from "../features/timeline/TimelineView";
import { events } from "../lib/ipc";
import { useFirewallStore } from "../stores/firewallStore";
import { useIntelStore } from "../stores/intelStore";
import { useNetworkStore } from "../stores/networkStore";
import { usePrivacyStore } from "../stores/privacyStore";
import { useProcessStore } from "../stores/processStore";
import { useSecurityStore } from "../stores/securityStore";
import { useSettingsStore } from "../stores/settingsStore";
import { useSystemStore } from "../stores/systemStore";
import { useUiStore } from "../stores/uiStore";
import { VIEWS, getView, isPlanned, type ViewId } from "./navigation";

const STATUS_REFRESH_MS = 30_000;

function ActiveView({ id }: { id: ViewId }) {
  const view = getView(id);
  if (isPlanned(view)) return <PlannedView view={view} />;
  switch (id) {
    case "dashboard":
      return <DashboardView />;
    case "network":
      return <NetworkView />;
    case "ports":
      return <PortsView />;
    case "processes":
      return <ProcessesView />;
    case "settings":
      return <SettingsView />;
    case "timeline":
      return <TimelineView />;
    case "privacy":
      return <PrivacyView />;
    case "security":
      return <SecurityView />;
    case "firewall":
      return <FirewallView />;
    default:
      return <PlannedView view={view} />;
  }
}

export function App() {
  const activeView = useUiStore((s) => s.activeView);
  const navigate = useUiStore((s) => s.navigate);

  // Bootstrap: static info, status, settings, then live metrics.
  useEffect(() => {
    const system = useSystemStore.getState();
    void system.loadInfo();
    void system.loadAppStatus();
    void useSettingsStore.getState().load();

    let disposed = false;
    const cleanups: (() => void)[] = [];
    void system.startLive().then((off) => (disposed ? off() : cleanups.push(off)));
    void useIntelStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void useNetworkStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void usePrivacyStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void useFirewallStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void useSecurityStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void useProcessStore
      .getState()
      .startLive()
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void events
      .onNavigate((view) => {
        if (VIEWS.some((v) => v.id === view)) useUiStore.getState().navigate(view as ViewId);
      })
      .then((off) => (disposed ? off() : cleanups.push(off)));
    void events
      .onSettingsChanged((s) => useSettingsStore.getState().applyExternal(s))
      .then((off) => (disposed ? off() : cleanups.push(off)));
    const timer = window.setInterval(
      () => void useSystemStore.getState().loadAppStatus(),
      STATUS_REFRESH_MS,
    );

    return () => {
      disposed = true;
      window.clearInterval(timer);
      cleanups.forEach((off) => off());
    };
  }, []);

  // Ctrl+1..9 switches views.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.metaKey) return;
      const n = Number.parseInt(e.key, 10);
      const view = VIEWS[n - 1];
      if (view) {
        e.preventDefault();
        navigate(view.id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);

  return (
    <div className="shell">
      <Sidebar />
      <main className="main">
        <TopBar />
        <div className="content" key={activeView}>
          <ActiveView id={activeView} />
        </div>
      </main>
      <StatusBar />
      <FirewallDialogs />
      <CommandPalette />
      <Toaster />
    </div>
  );
}
