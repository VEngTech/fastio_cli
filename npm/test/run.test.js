"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn, spawnSync } = require("child_process");

const skip = os.platform() === "win32" ? "uses a shell script as the binary" : false;

/** A directory with a copy of run.js and `script` as the binary, or none. */
function setUp(script) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fastio-run-"));
  for (const file of ["run.js", "package.json"]) {
    fs.copyFileSync(path.join(__dirname, "..", file), path.join(dir, file));
  }
  if (script !== null) {
    fs.writeFileSync(path.join(dir, "fastio"), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  }
  return dir;
}

/** Run a copy of run.js beside `script` as the binary, or beside no binary. */
function runWith(script, args = []) {
  const dir = setUp(script);
  try {
    return spawnSync(process.execPath, [path.join(dir, "run.js"), ...args], {
      encoding: "utf8",
      timeout: 30000,
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("a missing binary fails with a message", () => {
  const result = runWith(null);
  assert.strictEqual(result.status, 1);
  assert.match(result.stderr, /Failed to run fastio/);
});

test("a binary killed by a signal exits with 128 plus the signal number", { skip }, () => {
  const result = runWith("kill -KILL $$");
  assert.strictEqual(result.status, 137);
  assert.match(result.stderr, /terminated by SIGKILL/);
});

test("the binary's own exit code and arguments pass through", { skip }, () => {
  assert.strictEqual(runWith("exit 7").status, 7);
  const ok = runWith('echo "$1"', ["hello"]);
  assert.strictEqual(ok.status, 0);
  assert.strictEqual(ok.stdout, "hello\n");
});

/**
 * Start run.js in its own session, so without a controlling terminal, send it
 * `signal` once the binary prints "ready", and return how it ended.
 */
async function signalled(script, signal) {
  const dir = setUp(script);
  const launcher = spawn(process.execPath, [path.join(dir, "run.js")], {
    detached: true,
    stdio: ["ignore", "pipe", "inherit"],
  });
  const guard = setTimeout(() => process.kill(-launcher.pid, "SIGKILL"), 20000);
  try {
    let output = "";
    let sent = false;
    launcher.stdout.on("data", (chunk) => {
      output += chunk;
      if (!sent && output.includes("ready")) {
        sent = true;
        launcher.kill(signal);
      }
    });
    // "close" also waits for the binary, which holds the same stdout.
    return await new Promise((resolve) => {
      launcher.on("close", (code, endedBy) => resolve({ code, endedBy, output }));
    });
  } finally {
    clearTimeout(guard);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const WAIT = "echo ready; while :; do sleep 0.05; done";

for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) {
  const name = signal.slice(3);

  test(`${signal} reaches the binary, whose own exit code is kept`, { skip }, async () => {
    const result = await signalled(`trap 'echo stopped; exit 5' ${name}\n${WAIT}`, signal);
    assert.strictEqual(result.code, 5);
    assert.strictEqual(result.output, "ready\nstopped\n");
  });

  test(`a binary ended by ${signal} ends the launcher the same way`, { skip }, async () => {
    const result = await signalled(WAIT, signal);
    assert.strictEqual(result.endedBy, signal);
  });
}
