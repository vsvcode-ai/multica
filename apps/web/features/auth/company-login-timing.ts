// Tab-local numeric timings survive the round trip to the identity provider.
// Clearing at workspace entry also keeps subsequent navigation out of the sample.
const key = "multica.company-login.timing";
const maxAge = 30 * 60_000;

export function timeCompanyLogin(stage: "entry" | "authorize" | "callback" | "session" | "workspace") {
  const now = Date.now();
  try {
    if (stage === "entry") {
      sessionStorage.setItem(key, JSON.stringify({ start: now, last: now }));
      return;
    }
    const raw = sessionStorage.getItem(key);
    if (!raw) return;
    const { start, last } = JSON.parse(raw);
    if (!Number.isFinite(start) || !Number.isFinite(last) || now < last || now - start > maxAge) {
      sessionStorage.removeItem(key);
      return;
    }
    console.info("[company-login]", stage, { stageMs: now - last, totalMs: now - start });
    if (stage === "workspace") sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, JSON.stringify({ start, last: now }));
  } catch {
    // Diagnostics are optional when browser storage is unavailable.
  }
}
