# Authenticatiebeveiliging Buitengast-App

## Echte architectuur (inventaris)

De inchecktool is **geen** server-app.

| Onderdeel | Wat het echt is |
|---|---|
| Deze repo `Hoevenaars/Buitengast-App` | Statische site: `index.html` + icoon + ping-workflow |
| Hosting | GitHub Pages: `https://hoevenaars.github.io/Buitengast-App/` (branch `main`, map `/`) |
| Backend | Supabase-project `cxsbtdacemqtkpymgcvo` |
| Client-auth | Browser praat rechtstreeks met Supabase Auth via de publishable key |
| Teamtoegang | Gedeeld account `toegang@buitengast-incheck.nl` + gedeeld wachtwoord |
| Rollen | Na teamlogin kiest iemand zelf een naam en rol in de browser |
| Beheer | Rol Admin alleen voor naam Nick, na RPC `beheer_wachtwoord_klopt` |
| Administratie | Code stond in de client (`CODE_ADMINISTRATIE`) |
| Data | Tabel `buitengast_kv`, alleen zichtbaar met een team-sessie |
| Mail | Resend bestaat al op accountniveau (domein `buitengast.nl`, key “Buitengast site sending”). Deze repo verstuurde zelf nog geen mail |
| Andere site | `Hoevenaars/Buitengast-Site` / Vercel-project `buitengast` is de publieke website, niet deze inchecktool |

Er zat geen API, geen lockout, geen server-side Beheer-sessie en geen audit van mislukte logins in deze repo.

Een volledige server-herschrijving zou de live GitHub Pages-incheck omgooien. Daarom is de kleinste poort toegevoegd die bij deze architectuur past: **Postgres-lockout op het bestaande Supabase-project** plus een **Supabase Edge Function** `auth-gate`. GitHub Pages blijft de UI. Er is geen nieuw betaald product nodig.

## Wat deze wijziging doet

1. Beheer-login kan via de Edge Function. Die ziet het echte client-IP en praat met de database via de service role.
2. Na 3 mislukte pogingen binnen 15 minuten volgt 60 minuten lockout **per IP en per poort** (`toegang`, `beheer`, `administratie`). Het gedeelde account wordt niet globaal dichtgezet.
3. Bij een nieuwe lockout gaat **één** mail via Resend naar `nhoevenaars@gmail.com`, als `RESEND_API_KEY` in de Function-secrets staat.
4. De mail noemt project, datum, tijd, IP en lockout-einde (Europe/Amsterdam).
5. Pogingen, lockouts, sessies en auditregels staan persistent in schema `auth_guard`.
6. Gelijktijdige pogingen van hetzelfde IP worden vastgezet met `pg_advisory_xact_lock`.
7. Beheer krijgt een server-side sessietoken (8 uur, hash in de database, intrekken bij wissel van gebruiker).
8. Elke poging, lockout, herstelactie en sessie komt in `auth_guard.audit_log`.
9. Herstel: wachten tot de lockout afloopt, of `sql/herstel-lockout.sql`. Beheerwachtwoord vergeten blijft de resetmail.

Zolang de Edge Function nog niet is gedeployed, valt de client terug op de lockout-RPC’s. Team-inchecken blijft werken.

## Uitrol (niet in deze PR gedaan)

Deze PR deployt niets en merget niets.

1. SQL `supabase/migrations/20261224220000_auth_lockout_beheer.sql` uitvoeren in de SQL-editor van project `cxsbtdacemqtkpymgcvo`.
2. Daarna de bijgewerkte `index.html` live zetten (GitHub Pages volgt `main`).
3. Edge Function deployen:
   ```bash
   supabase functions deploy auth-gate --project-ref cxsbtdacemqtkpymgcvo
   ```
4. Function-secrets zetten, nooit in de client:
   - `RESEND_API_KEY` (bestaande Resend-key, geen nieuw mailproduct)
   - `AUTH_EMAIL_FROM` bijvoorbeeld `Buitengast <beveiliging@buitengast.nl>`
   - `AUTH_EMAIL_MODE=send` in productie; `log` of `off` bij tests
5. Eenmalig de administratiecode hashen, via Beheer of:
   ```sql
   -- Alleen nadat een Beheer-sessie bestaat, of tijdelijk als eigenaar:
   insert into auth_guard.administratie_geheim (id, code_hash)
   values (1, encode(digest('NIEUWE-CODE', 'sha256'), 'hex'))
   on conflict (id) do update set code_hash = excluded.code_hash, gezet_op = now();
   ```
   Zet daarna een nieuwe code; de oude stond in de publieke client.

## Herstel

- Lockout van één campingtelefoon: ander IP (mobiele data) kan Beheer nog openen. Het gedeelde account blijft bruikbaar voor andere IP’s.
- Direct ontgrendelen: SQL in `sql/herstel-lockout.sql`.
- Beheerwachtwoord kwijt: knop **Beheerwachtwoord vergeten** (resetmail).
- Function of SQL nog niet uitgerold: oude login blijft de fallback, zonder de nieuwe lockout.

## Resterend risico

- GitHub Pages blijft een statische client. Iemand met de publishable key kan GoTrue nog rechtstreeks aanroepen en zo de team-lockout van de UI omzeilen. De Edge Function dekt de normale app, niet elke directe Auth-aanroep.
- Alle medewerkers op dezelfde camping-wifi delen vaak één publiek IP. Drie foute Beheer-pogingen vanaf die wifi blokkeren Beheer voor dat IP, niet voor andere netwerken.
- Rolkeuze (Receptie, Diner, …) blijft een clientkeuze na het teamwachtwoord. Alleen Beheer en Administratie hebben een extra geheim.
- De publishable key en het toegang e-mailadres blijven in de client; dat is nodig voor Supabase in de browser. Service role en Resend-key horen daar niet.
- Tot de administratiehash op de server staat, blijft de oude clientcode de fallback.
- Deze Cloud Agent heeft geen toegang tot het live Supabase-project van de inchecktool. SQL en Function zijn daarom niet op productie gezet.
