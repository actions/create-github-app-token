import { readdirSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { snapshot, test } from "node:test";

const execFileAsync = promisify(execFile);
const stripAnsi = (text) => text.replace(/\u001B\[[0-?]*[ -/]*[@-~]/g, "");

// Serialize strings as-is so multiline output is human-readable in snapshots
snapshot.setDefaultSnapshotSerializers([
  (value) => (typeof value === "string" ? value : undefined),
]);

// Get all files in tests directory
const files = readdirSync("tests");

// Files to ignore
const ignore = [
  "index.js",
  "index.js.snapshot",
  "main.js",
  "mock-agent.js",
  "README.md",
];

const testFiles = files.filter((file) => !ignore.includes(file)).sort();

// Throw an error if there is a file that does not end with test.js in the tests directory
for (const file of testFiles) {
  if (!file.endsWith(".test.js")) {
    throw new Error(`File ${file} does not end with .test.js`);
  }
  test(file, async (t) => {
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
    let stderr, stdout;
    try {
      // Omit stack traces so snapshots don't change with Node.js or dependency updates
      ({ stderr, stdout } = await execFileAsync(
        "node",
        ["--stack-trace-limit=0", `tests/${file}`],
        { env },
      ));
    } catch (error) {
      if (!(error instanceof Error) || !("stderr" in error) || !("stdout" in error)) {
        throw error;
      }

      ({ stderr, stdout } = error);
    }
    const trimmedStderr = stripAnsi(stderr).replace(/\r?\n$/, "");
    const trimmedStdout = stripAnsi(stdout).replace(/\r?\n$/, "");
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
