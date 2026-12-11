// OSC 52 writes only. Never answer terminal requests to read the host clipboard.
export function terminalClipboardText(data) {
  const separator = data.indexOf(";");
  if (separator < 0 || !["", "c"].includes(data.slice(0, separator))) return;
  const encoded = data.slice(separator + 1);
  if (encoded === "?" || encoded.length > 4 * Math.ceil((2 * 1024 * 1024) / 3) ||
      encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) return;
  try {
    const bytes = Uint8Array.from(atob(encoded), character => character.charCodeAt(0));
    if (bytes.length > 2 * 1024 * 1024) return;
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch { /* Ignore malformed terminal output. */ }
}

// Serializes terminal clipboard writes (at most one IPC call in flight) and
// collapses bursts to the latest selection so OSC 52 handlers return true
// synchronously without pausing xterm.js or flooding native clipboard locks.
export function createTerminalClipboardWriter({ write, onCopied, onFailed }) {
  let inFlight = false;
  let hasPending = false;
  let pendingText = "";
  let disposed = false;

  const drain = async () => {
    if (inFlight || disposed) return;
    inFlight = true;
    try {
      while (!disposed && hasPending) {
        const text = pendingText;
        hasPending = false;
        pendingText = "";
        try {
          await write(text);
          if (!disposed && !hasPending) onCopied?.();
        } catch {
          if (!disposed && !hasPending) onFailed?.();
        }
      }
    } finally {
      inFlight = false;
      if (!disposed && hasPending) void drain();
    }
  };

  return {
    write(text) {
      if (disposed) return;
      pendingText = text;
      hasPending = true;
      void drain();
    },
    dispose() {
      disposed = true;
      hasPending = false;
      pendingText = "";
    },
  };
}
