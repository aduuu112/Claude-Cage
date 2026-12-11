import test from "node:test";
import assert from "node:assert/strict";
import { createTerminalClipboardWriter, terminalClipboardText } from "./terminal-clipboard.mjs";

test("OSC 52 accepts UTF-8 clipboard writes within the shared clipboard limit", () => {
  const text = "Claude 回复\n含有换行和 emoji 🖼️";
  assert.equal(terminalClipboardText(`c;${Buffer.from(text).toString("base64")}`), text);
  assert.equal(terminalClipboardText(";"), "");
  const maximum = "x".repeat(2 * 1024 * 1024);
  assert.equal(terminalClipboardText(`c;${Buffer.from(maximum).toString("base64")}`), maximum);
  assert.equal(terminalClipboardText(`c;${Buffer.from(maximum + "x").toString("base64")}`), undefined);
});

test("OSC 52 ignores clipboard reads, other selections and malformed content", () => {
  for (const value of ["c;?", "p;eA==", "c", "c;%%%", "c;eA", "c;e===", "c;/w=="])
    assert.equal(terminalClipboardText(value), undefined, value);
});

test("createTerminalClipboardWriter serializes writes and coalesces rapid selection bursts", async () => {
  const started = [];
  const resolvers = [];
  let active = 0;
  let maxConcurrent = 0;
  let copied = 0;
  let failed = 0;

  const writer = createTerminalClipboardWriter({
    write: (text) => new Promise((resolve, reject) => {
      started.push(text);
      active++;
      maxConcurrent = Math.max(maxConcurrent, active);
      resolvers.push({
        resolve: () => { active--; resolve(); },
        reject: (err) => { active--; reject(err); },
      });
    }),
    onCopied: () => copied++,
    onFailed: () => failed++,
  });

  // Burst of 4 rapid mouse-drag selections while first write is still in flight.
  writer.write("first");
  writer.write("second");
  writer.write("third");
  writer.write("final");

  assert.equal(started.length, 1);
  assert.deepEqual(started, ["first"]);
  assert.equal(maxConcurrent, 1);

  // Even if the superseded first write fails, no stale error toast should fire
  // while the newer selection is queued right behind it.
  resolvers[0].reject(new Error("clipboard locked"));
  await new Promise((r) => setTimeout(r, 0));

  assert.deepEqual(started, ["first", "final"]);
  assert.equal(maxConcurrent, 1);
  assert.equal(failed, 0);

  resolvers[1].resolve();
  await new Promise((r) => setTimeout(r, 0));

  assert.equal(copied, 1);
  assert.equal(failed, 0);

  // A failure with no newer selection queued notifies once.
  writer.write("fail-last");
  resolvers[2].reject(new Error("still locked"));
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(failed, 1);

  // Disposing suppresses queued writes and late callbacks.
  writer.write("in-flight");
  writer.write("dropped");
  writer.dispose();
  resolvers[3].resolve();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(started, ["first", "final", "fail-last", "in-flight"]);
  assert.equal(copied, 1);
});
