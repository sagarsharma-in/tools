// Tools backend for sagarsharma.in/tools.
import { handleEmail } from "./email.js";
import * as domain from "./api/domain.js";
import * as dkim from "./api/dkim.js";
import * as propagation from "./api/propagation.js";
import * as spf from "./api/spf.js";
import * as clientSetup from "./api/client-setup.js";
import * as portTest from "./api/port-test.js";
import * as rbl from "./api/rbl.js";
import * as blacklist from "./api/blacklist.js";
import * as ipIntel from "./api/ip-intel.js";
import * as emailTest from "./api/email-test.js";
import * as bimi from "./api/bimi.js";

function normalizeDomainParam(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (s.includes("@")) {
    s = s.split("@").pop().replace(/[>\s]+$/g, "");
  }
  return s
    .replace(/^(https?:\/\/)?(www\.)?/, "")
    .split("/")[0]
    .split("?")[0]
    .replace(/\.+$/, "");
}

const routes = {
  "/api": domain,
  "/api/dkim": dkim,
  "/api/propagation": propagation,
  "/api/spf": spf,
  "/api/client-setup": clientSetup,
  "/api/port-test": portTest,
  "/api/rbl": rbl,
  "/api/blacklist": blacklist,
  "/api/ip-intel": ipIntel,
  "/api/email-test": emailTest,
  "/api/bimi": bimi,
};

const json = (body, status) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });

export default {
  email: handleEmail,

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/^\/tools(\/|$)/, "/") || "/";
    const route = routes[pathname];

    if (route) {
      // Sanitize domain/target params for all API endpoints (safe for IPv4 & IPv6 too)
      for (const key of ["domain", "target"]) {
        if (url.searchParams.has(key)) {
          url.searchParams.set(key, normalizeDomainParam(url.searchParams.get(key)));
        }
      }

      try {
        const response = await route.handle({ request, env, ctx, url });
        if (response) return response;
      } catch (error) {
        return json({ error: "Something went wrong while running this check. Please try again." }, 500);
      }
      return json({ error: "Unknown request." }, 400);
    }
  if (pathname === "/") return json({ status: "ok", service: "tools" }, 200);

    return json({ error: "Unknown tool endpoint." }, 404);
  },
};
