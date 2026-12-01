import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const [, , distDir, ...nextArgs] = process.argv;
if (!distDir || nextArgs.length === 0) {
  console.error("Usage: node scripts/with-distdir.mjs <distDir> <next-subcommand> [...args]");
  process.exit(1);
}

const tsconfigPath = path.resolve(process.cwd(), "tsconfig.json");
const originalTsconfig = fs.existsSync(tsconfigPath) ? fs.readFileSync(tsconfigPath, "utf8") : null;
const nextBin = path.resolve(process.cwd(), "node_modules", "next", "dist", "bin", "next");

let exitCode = 1;
try {
  const res = spawnSync(process.execPath, [nextBin, ...nextArgs], {
    stdio: "inherit",
    env: { ...process.env, NEXT_DIST_DIR: distDir },
  });
  exitCode = res.status ?? 1;
} finally {
  if (originalTsconfig !== null) {
    fs.writeFileSync(tsconfigPath, originalTsconfig, "utf8");
  }
}
process.exit(exitCode);
