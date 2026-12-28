// Server-side auth gate for Buitengast-App.
// Secrets stay in Edge Function env: SUPABASE_SERVICE_ROLE_KEY, RESEND_API_KEY.
// Tests set AUTH_EMAIL_MODE=log so no live mail is sent.

import { createClient } from "npm:@supabase/supabase-js@2";

const PROJECT = "Buitengast-App";
const TOEGANG_EMAIL = "toegang@buitengast-incheck.nl";
const ALERT_TO = "nhoevenaars@gmail.com";
const ALLOWED_ORIGINS = new Set([
  "https://hoevenaars.github.io",
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:8080",
  "http://127.0.0.1:8080",
]);

type Json = Record<string, unknown>;

function corsHeaders(req: Request): HeadersInit {
  const origin = req.headers.get("origin") || "";
  const allow = ALLOWED_ORIGINS.has(origin) ? origin : "https://hoevenaars.github.io";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers":
      "authorization, x-client-info, apikey, content-type, x-retry-count, traceparent, tracestate, baggage",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}

function json(req: Request, body: Json, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function clientIp(req: Request): string {
  const cf = req.headers.get("cf-connecting-ip");
  const real = req.headers.get("x-real-ip");
  const forwarded = req.headers.get("x-forwarded-for");
  const raw = (cf || real || forwarded || "unknown").split(",")[0].trim();
  return raw || "unknown";
}

function amsterdamParts(iso: string): { datum: string; tijd: string } {
  const d = new Date(iso);
  const datum = new Intl.DateTimeFormat("nl-NL", {
    timeZone: "Europe/Amsterdam",
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  }).format(d);
  const tijd = new Intl.DateTimeFormat("nl-NL", {
    timeZone: "Europe/Amsterdam",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);
  return { datum, tijd };
}

async function sendLockoutEmail(opts: {
  poort: string;
  ip: string;
  eindigtOp: string;
  lockoutId: number;
}): Promise<{ sent: boolean; skipped: boolean; id?: string; error?: string }> {
  const mode = (Deno.env.get("AUTH_EMAIL_MODE") || "send").toLowerCase();
  const apiKey = Deno.env.get("RESEND_API_KEY") || "";
  const from = Deno.env.get("AUTH_EMAIL_FROM") || "Buitengast <beveiliging@buitengast.nl>";
  const start = amsterdamParts(new Date().toISOString());
  const eind = amsterdamParts(opts.eindigtOp);
  const subject = `Buitengast lockout ${opts.poort} (${opts.ip})`;
  const text = [
    `Project: ${PROJECT}`,
    `Poort: ${opts.poort}`,
    `Datum: ${start.datum}`,
    `Tijd: ${start.tijd} (Europe/Amsterdam)`,
    `IP: ${opts.ip}`,
    `Lockout tot: ${eind.datum} ${eind.tijd} (Europe/Amsterdam)`,
    `Lockout-id: ${opts.lockoutId}`,
  ].join("\n");

  if (mode === "log" || mode === "off" || !apiKey) {
    console.log("AUTH_EMAIL_SKIPPED", { subject, text, reason: !apiKey ? "missing_key" : mode });
    return { sent: false, skipped: true };
  }

  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `buitengast-lockout/${opts.lockoutId}`,
    },
    body: JSON.stringify({
      from,
      to: [ALERT_TO],
      subject,
      text,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { sent: false, skipped: false, error: payload?.message || `resend_${res.status}` };
  }
  return { sent: true, skipped: false, id: payload?.id };
}

function env(name: string): string {
  const v = Deno.env.get(name);
  if (!v) throw new Error(`missing ${name}`);
  return v;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders(req) });
  }
  if (req.method !== "POST") {
    return json(req, { error: "method_not_allowed" }, 405);
  }

  let body: Json;
  try {
    body = await req.json();
  } catch {
    return json(req, { error: "ongeldige_json" }, 400);
  }

  const action = String(body.action || "");
  const ip = clientIp(req);
  const supabaseUrl = env("SUPABASE_URL");
  const serviceKey = env("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || Deno.env.get("SUPABASE_PUBLISHABLE_KEY") || "";

  const admin = createClient(supabaseUrl, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  async function maybeMail(result: Json, poort: string) {
    if (result?.moet_mailen && result?.lockout_id && result?.eindigt_op) {
      const mail = await sendLockoutEmail({
        poort,
        ip,
        eindigtOp: String(result.eindigt_op),
        lockoutId: Number(result.lockout_id),
      });
      if (mail.sent || mail.skipped) {
        await admin.rpc("auth_guard_service_email_verzonden", { p_lockout_id: result.lockout_id });
      }
      return mail;
    }
    return null;
  }

  try {
    if (action === "toegang-status") {
      const { data, error } = await admin.rpc("auth_guard_service_status", { p_poort: "toegang", p_ip: ip });
      if (error) throw error;
      return json(req, { ip_verborgen: true, ...(data as Json) });
    }

    if (action === "toegang-login") {
      const password = String(body.password || "");
      if (!password) return json(req, { error: "wachtwoord_verplicht" }, 400);

      const status = await admin.rpc("auth_guard_service_status", { p_poort: "toegang", p_ip: ip });
      if (status.error) throw status.error;
      if ((status.data as Json)?.locked) {
        return json(req, { ok: false, locked: true, eindigt_op: (status.data as Json).eindigt_op }, 423);
      }

      const tokenRes = await fetch(`${supabaseUrl}/auth/v1/token?grant_type=password`, {
        method: "POST",
        headers: {
          apikey: anonKey,
          Authorization: `Bearer ${anonKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: TOEGANG_EMAIL, password }),
      });
      const tokenBody = await tokenRes.json().catch(() => ({}));
      const gelukt = tokenRes.ok && !!tokenBody.access_token;
      const poging = await admin.rpc("auth_guard_service_poging", {
        p_poort: "toegang",
        p_ip: ip,
        p_gelukt: gelukt,
      });
      if (poging.error) throw poging.error;
      const result = poging.data as Json;
      await maybeMail(result, "toegang");
      if (!gelukt) {
        return json(req, {
          ok: false,
          locked: !!result.locked,
          eindigt_op: result.eindigt_op || null,
          resterend: result.resterend ?? null,
          error: "onjuist_wachtwoord",
        }, result.locked ? 423 : 401);
      }
      return json(req, {
        ok: true,
        session: {
          access_token: tokenBody.access_token,
          refresh_token: tokenBody.refresh_token,
          expires_in: tokenBody.expires_in,
          token_type: tokenBody.token_type,
        },
      });
    }

    const authHeader = req.headers.get("authorization") || "";
    const userJwt = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7) : "";
    if (!userJwt) return json(req, { error: "niet_ingelogd" }, 401);

    const userClient = createClient(supabaseUrl, anonKey, {
      auth: { persistSession: false, autoRefreshToken: false },
      global: { headers: { Authorization: `Bearer ${userJwt}` } },
    });
    const { data: userData, error: userError } = await userClient.auth.getUser(userJwt);
    if (userError || !userData?.user) return json(req, { error: "niet_ingelogd" }, 401);

    if (action === "beheer-login") {
      const password = String(body.password || "");
      const { data, error } = await admin.rpc("auth_guard_service_beheer_inloggen", { p_pw: password, p_ip: ip });
      if (error) throw error;
      const result = data as Json;
      await maybeMail(result, "beheer");
      if (!result.ok) {
        return json(req, {
          ok: false,
          locked: !!result.locked,
          eindigt_op: result.eindigt_op || null,
          resterend: result.resterend ?? null,
        }, result.locked ? 423 : 401);
      }
      return json(req, { ok: true, token: result.token, verloopt_over_seconden: result.verloopt_over_seconden });
    }

    if (action === "beheer-sessie") {
      const token = String(body.token || "");
      const { data, error } = await userClient.rpc("beheer_sessie_geldig", { p_token: token });
      if (error) throw error;
      return json(req, { ok: data === true });
    }

    if (action === "beheer-uitloggen") {
      const token = String(body.token || "");
      await userClient.rpc("beheer_sessie_intrekken", { p_token: token });
      return json(req, { ok: true });
    }

    if (action === "administratie-login") {
      const code = String(body.code || "");
      const status = await admin.rpc("auth_guard_service_status", { p_poort: "administratie", p_ip: ip });
      if (status.error) throw status.error;
      if ((status.data as Json)?.locked) {
        return json(req, { ok: false, locked: true, eindigt_op: (status.data as Json).eindigt_op }, 423);
      }
      const { data, error } = await admin.rpc("auth_guard_service_administratie_klopt", { p_code: code, p_ip: ip });
      if (error) throw error;
      const result = data as Json;
      if (result.fallback) {
        return json(req, { ok: false, fallback: true, error: result.error }, 409);
      }
      await maybeMail(result, "administratie");
      if (!result.ok) {
        return json(req, {
          ok: false,
          locked: !!result.locked,
          eindigt_op: result.eindigt_op || null,
          resterend: result.resterend ?? null,
        }, result.locked ? 423 : 401);
      }
      return json(req, { ok: true });
    }

    return json(req, { error: "onbekende_actie" }, 400);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error("auth-gate", message);
    return json(req, { error: "serverfout" }, 500);
  }
});
