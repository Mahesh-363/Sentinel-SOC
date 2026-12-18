import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const port = process.env.PLAYWRIGHT_PORT || "3100";
const distDir = process.env.NEXT_DIST_DIR || ".next-playwright";
const nextBin = path.resolve(process.cwd(), "node_modules", "next", "dist", "bin", "next");
const buildIdPath = path.resolve(process.cwd(), distDir, "BUILD_ID");
const tsconfigPath = path.resolve(process.cwd(), "tsconfig.json");
const originalTsconfig = fs.existsSync(tsconfigPath) ? fs.readFileSync(tsconfigPath, "utf8") : null;
const env = { ...process.env, NEXT_DIST_DIR: distDir };

const forceBuild = process.env.PLAYWRIGHT_FORCE_BUILD === "1";
const hasExistingBuild = fs.existsSync(buildIdPath);

if (forceBuild || !hasExistingBuild) {
  console.log(`[playwright-server] Building Next.js app in ${distDir}...`);
  try {
    const build = spawnSync(process.execPath, [nextBin, "build"], { stdio: "inherit", env });
    if (build.status !== 0) {
      process.exit(build.status ?? 1);
    }
  } finally {
    if (originalTsconfig !== null) {
      fs.writeFileSync(tsconfigPath, originalTsconfig, "utf8");
    }
  }
} else {
  console.log(`[playwright-server] Reusing existing Next.js build in ${distDir} (BUILD_ID present).`);
}

const server = spawn(process.execPath, [nextBin, "start", "-p", port], { stdio: "inherit", env });
const shutdown = () => {
  server.kill("SIGTERM");
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
server.on("exit", (code) => process.exit(code ?? 0));
