// Builds the elevated firewall helper in release mode and places it where the Tauri
// bundler expects a sidecar binary (`src-tauri/binaries/<name>-<target triple>.exe`).
// The installer then puts it next to portlens.exe as `portlens-fw-helper.exe`, which is
// where the app looks for it. Used by `npm run release`.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const rustcInfo = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
const triple = /^host: (\S+)$/m.exec(rustcInfo)?.[1];
if (!triple) throw new Error("could not read the host target triple from rustc -vV");

execFileSync("cargo", ["build", "--release", "--locked", "-p", "portlens-fw-helper"], {
  cwd: root,
  stdio: "inherit",
});

const outDir = join(root, "src-tauri", "binaries");
mkdirSync(outDir, { recursive: true });
const target = join(outDir, `portlens-fw-helper-${triple}.exe`);
copyFileSync(join(root, "target", "release", "portlens-fw-helper.exe"), target);
console.log(`firewall helper ready: ${target}`);
