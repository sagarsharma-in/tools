// BACKEND API ENDPOINT #7: /api/rbl (Used by Tool #8 - NDR & Blacklist Troubleshooter)
// Answers /api/rbl (served as /tools/api/rbl).
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { runRblChecks } = makeHelpers(env, request);
  const rawTarget = (url.searchParams.get('target') || '').trim().toLowerCase();
  const cleanTarget = rawTarget.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0];

  if (!cleanTarget) {
    return new Response(JSON.stringify({ error: 'No IP or domain provided for blacklist check.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const rblResult = await runRblChecks(cleanTarget);
  return new Response(JSON.stringify(rblResult), {
    headers: { 'Content-Type': 'application/json' }
  });
}
