-- Recovery: unlock one IP without changing the shared team password.
-- Run in the Supabase SQL editor as a database owner / service role.
-- Replace the IP address. Optional second argument: 'toegang', 'beheer' or 'administratie'.

-- Example:
--   select public.auth_guard_ontgrendel('203.0.113.10', 'beheer');

-- See current lockouts:
--   select id, poort, ip, gestart_op, eindigt_op, email_verzonden_op
--   from auth_guard.lockouts
--   where opgeheven_op is null
--   order by gestart_op desc;

-- See recent audit events:
--   select created_at, gebeurtenis, poort, ip, details
--   from auth_guard.audit_log
--   order by created_at desc
--   limit 100;
