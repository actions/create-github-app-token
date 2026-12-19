import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { stripVTControlCharacters } from "node:util";

import { snapshot, test } from "node:test";

import { test as testMain } from "./main.js";

// Serialize strings as-is so multiline output is human-readable in snapshots
snapshot.setDefaultSnapshotSerializers([
  (value) => (typeof value === "string" ? value : undefined),
]);

test("omitting import.meta cannot silently skip a scenario", async (t) => {
  await t.assert.rejects(testMain({ env: {} }), /Pass import\.meta/);
});

// Get all files in tests directory
const files = readdirSync("tests");

// Files to ignore
const ignore = [
  "index.js",
  "index.js.snapshot",
  "main.js",
  "mock-agent.js",
  "post.js",
  "README.md",
  "scenario.js",
];

const testFiles = files.filter((file) => !ignore.includes(file)).sort();

// Throw an error if there is a file that does not end with test.js in the tests directory
for (const file of testFiles) {
  if (!file.endsWith(".test.js")) {
    throw new Error(`File ${file} does not end with .test.js`);
  }
  test(file, async (t) => {
    const { default: scenario } = await import(`./${file}`);
    const { expectedExitCode } = scenario;
    t.assert.ok(Number.isInteger(expectedExitCode), "Expected an integer exit code");

    // Override Actions environment variables that change `core`’s behavior
    const {
      GITHUB_OUTPUT,
      GITHUB_STATE,
      HTTP_PROXY,
      HTTPS_PROXY,
      http_proxy,
      https_proxy,
      NO_PROXY,
      no_proxy,
      NODE_OPTIONS,
      NODE_USE_ENV_PROXY,
      ...env
    } = process.env;
    // Omit stack traces so snapshots don't change with Node.js or dependency updates
    const { error, status, stderr, stdout } = spawnSync(
      process.execPath,
      ["--stack-trace-limit=0", `tests/${file}`],
      { env, encoding: "utf8" },
    );
    if (error) throw error;

    await t.test("exit code", (t) => {
      t.assert.strictEqual(status, expectedExitCode);
    });
    const trimmedStderr = stripVTControlCharacters(stderr).replace(/\r?\n$/, "");
    const trimmedStdout = stripVTControlCharacters(stdout).replace(/\r?\n$/, "");

    if (/^::group::/m.test(trimmedStdout)) {
      t.assert.strictEqual(
        trimmedStderr,
        "",
        "Use stdout for all output in this scenario so the runner can't interleave stderr with log groups.",
      );
    }

    await t.test("stderr", (t) => {
      if (trimmedStderr) t.assert.snapshot(trimmedStderr);
      else t.assert.strictEqual(trimmedStderr, "");
    });
    await t.test("stdout", (t) => {
      if (trimmedStdout) t.assert.snapshot(trimmedStdout);
      else t.assert.strictEqual(trimmedStdout, "");
    });
  });
}
