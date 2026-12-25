#!/usr/bin/env node
"use strict";

const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

const dir = path.dirname(require.resolve("./package.json"));
const isWindows = os.platform() === "win32";
const binary = path.join(dir, isWindows ? "fastio.exe" : "fastio");

/** Signals passed on to the program, which decides how to stop. */
const FORWARDED = ["SIGTERM", "SIGINT", "SIGHUP"];

/** Whether this process has a controlling terminal. */
function hasTerminal() {
  try {
    fs.closeSync(fs.openSync("/dev/tty", "r"));
    return true;
  } catch (_) {
    return false;
  }
}

/**
 * Whether the program already received `signal` itself. A terminal sends
 * Ctrl-C to both processes, and a second one tells the program to quit at
 * once. A Windows console sends its events to both as well.
 */
function alreadyDelivered(signal) {
  return isWindows || (signal === "SIGINT" && hasTerminal());
}

function fail(err) {
  console.error(`Failed to run fastio: ${err.message}`);
  console.error("Try reinstalling: npm install -g @vividengine/fastio-cli");
  process.exit(1);
}

let child;
for (const signal of FORWARDED) {
  // Handling the signal also keeps this process waiting for the program.
  process.on(signal, () => {
    if (child && !alreadyDelivered(signal)) {
      child.kill(signal);
    }
  });
}

try {
  child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
} catch (err) {
  fail(err);
}
child.on("error", (err) => {
  // Also reported when a signal could not be sent; the program still runs.
  if (child.pid === undefined) {
    fail(err);
  }
});
child.on("exit", (status, signal) => {
  if (!signal) {
    process.exit(status);
  }
  const code = 128 + (os.constants.signals[signal] || 0);
  if (isWindows || !FORWARDED.includes(signal)) {
    console.error(`fastio was terminated by ${signal}`);
    process.exit(code);
  }
  // End by the same signal, so the caller sees what stopped the program.
  process.removeAllListeners(signal);
  process.kill(process.pid, signal);
  setTimeout(() => process.exit(code), 1000);
});
