import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const FORBIDDEN_SPECIFIER = /\b(?:node|bun):[a-zA-Z0-9_/-]+/gu;

const workerBuild = await Bun.build({
  entrypoints: [join(root, "src", "worker", "index.ts")],
  target: "browser",
  format: "esm",
  minify: true,
});

if (!workerBuild.success) {
  for (const log of workerBuild.logs) console.error(log);
  process.exit(1);
}

const workerText = await workerBuild.outputs[0]!.text();
const workerBytes = new Uint8Array(await workerBuild.outputs[0]!.arrayBuffer());
const workerMatches = workerText.match(FORBIDDEN_SPECIFIER);
if (workerMatches && workerMatches.length > 0) {
  console.error(`Worker bundle contains forbidden specifier(s): ${workerMatches.join(", ")}`);
  process.exit(1);
}

const clientBuild = await Bun.build({
  entrypoints: [join(root, "src", "client", "main.ts")],
  target: "browser",
  format: "esm",
  minify: true,
});

if (!clientBuild.success) {
  for (const log of clientBuild.logs) console.error(log);
  process.exit(1);
}
const clientBytes = new Uint8Array(await clientBuild.outputs[0]!.arrayBuffer());

function assertExactBytes(label: string, expected: Uint8Array, actualPath: string): void {
  if (!existsSync(actualPath)) {
    console.error(`Missing staged artifact ${label}: ${actualPath}`);
    process.exit(1);
  }
  const actual = readFileSync(actualPath);
  if (Buffer.compare(Buffer.from(expected), actual) !== 0) {
    console.error(`Staged artifact ${label} is out of date with source (run bun run build).`);
    process.exit(1);
  }
}

function assertExactFileSet(dir: string, expectedNames: readonly string[], label: string): void {
  const actual = readdirSync(dir).sort();
  const expected = [...expectedNames].sort();
  if (actual.length !== expected.length || actual.some((f, i) => f !== expected[i])) {
    console.error(
      `Staged ${label} file set mismatch: expected [${expected.join(", ")}], found [${actual.join(", ")}]`,
    );
    process.exit(1);
  }
}

const artifactsDir = join(root, "deploy", "takoform-edge-v1", "artifacts");
if (existsSync(join(artifactsDir, "worker"))) {
  const stagedWorkerPath = join(artifactsDir, "worker", "index.mjs");
  assertExactFileSet(join(artifactsDir, "worker"), ["index.mjs"], "worker");
  assertExactBytes("worker/index.mjs", workerBytes, stagedWorkerPath);

  // Verify exported handlers match WorkerVersion/1.0.0 declaration in main.tf (`["fetch", "scheduled"]`)
  const imported = (await import(pathToFileURL(stagedWorkerPath).href)) as {
    default?: Record<string, unknown>;
  };
  const exportedHandlers = Object.entries(imported.default ?? {})
    .filter(([, v]) => typeof v === "function")
    .map(([k]) => k)
    .sort();
  if (exportedHandlers.join(",") !== "fetch,scheduled") {
    console.error(
      `Worker default export handlers [${exportedHandlers.join(", ")}] disagree with WorkerVersion/1.0.0 declaration ["fetch", "scheduled"]`,
    );
    process.exit(1);
  }

  const mainTf = readFileSync(join(root, "deploy", "takoform-edge-v1", "main.tf"), "utf8");
  if (!mainTf.includes('worker_handlers = ["fetch", "scheduled"]')) {
    console.error('deploy/takoform-edge-v1/main.tf must declare worker_handlers = ["fetch", "scheduled"]');
    process.exit(1);
  }

  assertExactFileSet(
    join(artifactsDir, "assets"),
    ["app.js", "icon.svg", "index.html", "styles.css"],
    "assets",
  );
  assertExactBytes("assets/app.js", clientBytes, join(artifactsDir, "assets", "app.js"));
  assertExactBytes(
    "assets/index.html",
    readFileSync(join(root, "public", "index.html")),
    join(artifactsDir, "assets", "index.html"),
  );
  assertExactBytes(
    "assets/icon.svg",
    readFileSync(join(root, "public", "icon.svg")),
    join(artifactsDir, "assets", "icon.svg"),
  );
  assertExactBytes(
    "assets/styles.css",
    readFileSync(join(root, "src", "client", "styles.css")),
    join(artifactsDir, "assets", "styles.css"),
  );

  const migrationFiles = readdirSync(join(root, "migrations"))
    .filter((f) => f.endsWith(".sql"))
    .sort();
  assertExactFileSet(join(artifactsDir, "migrations"), migrationFiles, "migrations");
  for (const f of migrationFiles) {
    assertExactBytes(
      `migrations/${f}`,
      readFileSync(join(root, "migrations", f)),
      join(artifactsDir, "migrations", f),
    );
  }
}

console.log(
  `Bundle check passed: worker=${workerBytes.byteLength} bytes, client=${clientBytes.byteLength} bytes, 0 node:/bun: imports, handlers=[fetch,scheduled], staged artifacts match source byte-for-byte.`,
);
