import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { commands } from "../../lib/ipc";

import { useIntelStore } from "../../stores/intelStore";
import { useProcessStore } from "../../stores/processStore";
import { proc, snapshotOf } from "./fixtures";
import { ProcessesView } from "./ProcessesView";

vi.mock("../../lib/ipc", async (orig) => {
  const actual = await orig<typeof import("../../lib/ipc")>();
  return {
    ...actual,
    commands: {
      ...actual.commands,
      getProcessSnapshot: vi.fn(() => Promise.resolve(useProcessStore.getState().snapshot)),
      getProcessDetails: vi.fn(() =>
        Promise.resolve({
          pid: 100,
          createdAtMs: 1000,
          user: String.raw`PC\alice`,
          isElevated: false,
          architecture: "x64",
          unavailable: [],
        }),
      ),
    },
  };
});

const parent = proc(100, { name: "explorer.exe", cpuPercent: 2 });
const child = proc(200, {
  name: "notepad.exe",
  parentPid: 100,
  parentName: "explorer.exe",
  parentUid: parent.uid,
  parentState: "running",
  cpuPercent: 5,
});
const denied = proc(8, {
  name: "lsass.exe",
  status: "accessDenied",
  executablePath: null,
  cpuPercent: null,
  workingSetBytes: null,
});

describe("ProcessesView", () => {
  afterEach(cleanup);
  beforeEach(() =>
    useProcessStore.setState({
      snapshot: snapshotOf([parent, child, denied]),
      error: null,
      paused: false,
      watchers: 0,
      details: {},
    }),
  );

  it("lists processes and explains limited access instead of hiding it", () => {
    render(<ProcessesView />);
    const table = screen.getByRole("table", { name: "Processes" });
    expect(within(table).getByText("notepad.exe")).toBeTruthy();
    expect(within(table).getByText("lsass.exe")).toBeTruthy();
    expect(screen.getByText("1 processes have limited metadata")).toBeTruthy();
  });

  it("filters to limited-access processes", () => {
    render(<ProcessesView />);
    fireEvent.change(screen.getByLabelText("Access filter"), { target: { value: "limited" } });
    const table = screen.getByRole("table", { name: "Processes" });
    expect(within(table).queryByText("notepad.exe")).toBeNull();
    expect(within(table).getByText("lsass.exe")).toBeTruthy();
  });

  it("shows details, identity and children of the selected process", async () => {
    render(<ProcessesView />);
    const table = screen.getByRole("table", { name: "Processes" });
    fireEvent.click(within(table).getByText("explorer.exe"));
    expect(await screen.findByText(String.raw`PC\alice`)).toBeTruthy();
    expect(screen.getByText("Child processes (1)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /notepad\.exe/ }));
    expect(screen.getByText("explorer.exe (PID 100)")).toBeTruthy();
  });

  it("keeps the last values and says so when the selected process exits", async () => {
    render(<ProcessesView />);
    // Let the refresh started on mount settle before the backend "changes" the list.
    await act(async () => {});
    fireEvent.click(
      within(screen.getByRole("table", { name: "Processes" })).getByText("notepad.exe"),
    );
    useProcessStore.setState({ snapshot: snapshotOf([parent, denied]) });
    expect(await screen.findByText("This process is no longer running")).toBeTruthy();
  });

  it("does not replace the list while paused", async () => {
    render(<ProcessesView />);
    useProcessStore.getState().setPaused(true);
    vi.mocked(commands.getProcessSnapshot).mockResolvedValueOnce(snapshotOf([denied]));
    await useProcessStore.getState().refresh();
    expect(screen.getByText(/^Paused/)).toBeTruthy();
    const table = screen.getByRole("table", { name: "Processes" });
    expect(within(table).getByText("notepad.exe")).toBeTruthy();
  });
  it("shows the signature verdict from the intel cache", () => {
    const path = parent.executablePath ?? "";
    useIntelStore.setState({
      byPath: {
        [path.toLowerCase()]: {
          path,
          sha256: "a".repeat(64),
          sizeBytes: 1,
          modifiedAtMs: 1,
          signature: { status: "unsigned", kind: "none", publisher: null, detail: null },
          checkedAtMs: 1,
        },
      },
    });
    render(<ProcessesView />);
    const table = screen.getByRole("table", { name: "Processes" });
    expect(within(table).getByText("Unsigned")).toBeTruthy();
    expect(within(table).getAllByText("Pending").length).toBeGreaterThan(0);
    useIntelStore.setState({ byPath: {} });
  });
});
