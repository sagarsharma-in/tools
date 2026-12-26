// A test address is a bearer capability, not an authenticated mailbox.
export const EMAIL_REPORT_TTL = 3600;
export const isTestId = value => typeof value === "string" && /^check-[a-f0-9]{32}$/.test(value);
export function isFreshReport(report, now = Date.now()) {
  const received = Date.parse(report?.receivedAt || "");
  return Number.isFinite(received) && received <= now && now - received < EMAIL_REPORT_TTL * 1000;
}
export function reportJson(body, status = 200, extra = {}) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", ...extra } });
}
