import { spawnSync } from "node:child_process";
import { strict as assert } from "node:assert";
import { describe, it, before } from "node:test";

const DB = process.env.AUTH_TEST_DB || "buitengast_auth_test";

function psql(sql, extraEnv = {}) {
  const res = spawnSync(
    "psql",
    ["-d", DB, "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
    { encoding: "utf8", env: { ...process.env, ...extraEnv } },
  );
  if (res.status !== 0) {
    throw new Error(`psql failed: ${res.stderr || res.stdout}\nSQL: ${sql}`);
  }
  return (res.stdout || "").trim();
}

function asTeam(ip, sql) {
  return psql(`
    select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', false);
    select set_config('request.jwt.claim.role', 'authenticated', false);
    select set_config('request.headers', '{"cf-connecting-ip":"${ip}"}', false);
    set role authenticated;
    ${sql}
  `);
}

function asService(sql) {
  return psql(`
    select set_config('request.jwt.claim.role', 'service_role', false);
    set role service_role;
    ${sql}
  `);
}

describe("auth lockout", () => {
  before(() => {
    psql("drop schema if exists auth_guard cascade;");
    psql("drop schema if exists auth cascade;");
    psql("drop table if exists public.beheer_geheim cascade;");
    psql("drop function if exists public.beheer_wachtwoord_klopt(text);");
    psql("drop function if exists public.beheer_wachtwoord_klopt_intern(text);");
    psql("drop function if exists public.beheer_wachtwoord_zetten(text,text);");
    psql("drop function if exists public.beheer_wachtwoord_zetten_intern(text,text);");
    const setup = spawnSync("psql", ["-d", DB, "-v", "ON_ERROR_STOP=1", "-f", "sql/test-setup-auth.sql"], {
      encoding: "utf8",
    });
    if (setup.status !== 0) throw new Error(setup.stderr);
    const mig = spawnSync(
      "psql",
      ["-d", DB, "-v", "ON_ERROR_STOP=1", "-f", "supabase/migrations/20261224220000_auth_lockout_beheer.sql"],
      { encoding: "utf8" },
    );
    if (mig.status !== 0) throw new Error(mig.stderr + mig.stdout);
  });

  it("locks one IP after 3 failures and leaves another IP open", () => {
    asTeam("203.0.113.10", "select public.auth_beheer_inloggen('fout-1');");
    asTeam("203.0.113.10", "select public.auth_beheer_inloggen('fout-2');");
    const third = asTeam("203.0.113.10", "select public.auth_beheer_inloggen('fout-3');");
    const thirdJson = JSON.parse(third.split("\n").filter(Boolean).at(-1));
    assert.equal(thirdJson.locked, true);
    assert.equal(thirdJson.moet_mailen, true);

    const other = asTeam("203.0.113.20", "select public.auth_beheer_inloggen('goed-beheer');");
    const otherJson = JSON.parse(other.split("\n").filter(Boolean).at(-1));
    assert.equal(otherJson.ok, true);
    assert.ok(otherJson.token);

    const blocked = asTeam("203.0.113.10", "select public.auth_beheer_inloggen('goed-beheer');");
    const blockedJson = JSON.parse(blocked.split("\n").filter(Boolean).at(-1));
    assert.equal(blockedJson.locked, true);
    assert.equal(blockedJson.moet_mailen, false);
  });

  it("claims the lockout email only once", () => {
    const claimed = psql(`
      select count(*) from auth_guard.lockouts
      where ip = '203.0.113.10' and poort = 'beheer' and email_geclaimd_op is not null;
    `);
    assert.equal(claimed, "1");
  });

  it("keeps a valid Beheer session and rejects it after revoke", () => {
    const login = asTeam("198.51.100.8", "select public.auth_beheer_inloggen('goed-beheer');");
    const token = JSON.parse(login.split("\n").filter(Boolean).at(-1)).token;
    const ok = asTeam("198.51.100.8", `select public.beheer_sessie_geldig('${token}');`);
    assert.equal(ok.split("\n").filter(Boolean).at(-1), "t");
    asTeam("198.51.100.8", `select public.beheer_sessie_intrekken('${token}');`);
    const after = asTeam("198.51.100.8", `select public.beheer_sessie_geldig('${token}');`);
    assert.equal(after.split("\n").filter(Boolean).at(-1), "f");
  });

  it("is safe under concurrent failures from the same IP", () => {
    const ip = "192.0.2.55";
    const workers = [1, 2, 3, 4].map((n) =>
      spawnSync(
        "psql",
        [
          "-d",
          DB,
          "-v",
          "ON_ERROR_STOP=1",
          "-t",
          "-A",
          "-c",
          `
          select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', false);
          select set_config('request.headers', '{"cf-connecting-ip":"${ip}"}', false);
          set role authenticated;
          select public.auth_beheer_inloggen('concurrent-${n}');
          `,
        ],
        { encoding: "utf8" },
      ),
    );
    for (const w of workers) {
      assert.equal(w.status, 0, w.stderr);
    }
    const locks = psql(`
      select count(*) from auth_guard.lockouts
      where ip = '${ip}' and poort = 'beheer' and opgeheven_op is null;
    `);
    assert.equal(locks, "1");
    const emails = psql(`
      select count(*) from auth_guard.lockouts
      where ip = '${ip}' and poort = 'beheer' and email_geclaimd_op is not null;
    `);
    assert.equal(emails, "1");
  });

  it("lets service_role unlock an IP without locking the shared account", () => {
    const n = asService("select public.auth_guard_ontgrendel('203.0.113.10', 'beheer');");
    assert.equal(n.split("\n").filter(Boolean).at(-1), "1");
    const again = asTeam("203.0.113.10", "select public.auth_beheer_inloggen('goed-beheer');");
    const json = JSON.parse(again.split("\n").filter(Boolean).at(-1));
    assert.equal(json.ok, true);
  });

  it("does not expose lockout tables to the authenticated role", () => {
    const res = spawnSync(
      "psql",
      ["-d", DB, "-v", "ON_ERROR_STOP=1", "-c", "set role authenticated; select * from auth_guard.lockouts;"],
      { encoding: "utf8" },
    );
    assert.notEqual(res.status, 0);
  });
});
