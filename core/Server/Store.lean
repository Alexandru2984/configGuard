import Server.Postgres
import Server.Settings

/-!
# Saved reports

Every operation opens its own short-lived connection. Saving is rare compared to analyzing, and
this leaves no pool to manage and no stale connections after a database restart.
-/

namespace Server.Store

/-- A saved report, with the report as JSON text. -/
structure Saved where
  id : String
  createdAt : String
  expiresAt : String
  report : String

/--
Host, user, database and password come from the `PG*` environment. The time limits apply on both
sides, so a database that hangs cannot hold a thread for long.
-/
private def conninfo : String :=
  "application_name=configguard connect_timeout=3 tcp_user_timeout=5000 \
   options='-c statement_timeout=3000 -c lock_timeout=2000'"

private def query (sql : String) (params : Array String := #[]) :
    IO (Array (Array (Option String))) := do
  let connection ← Postgres.connect conninfo
  Postgres.execute connection sql params

/-- `created_at` and `expires_at` in ISO 8601, UTC. -/
private def times : String :=
  let iso (column : String) :=
    s!"to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')"
  s!"{iso "created_at"}, {iso "expires_at"}"

/-- 128 random bits in hexadecimal. -/
def newId : IO String := do
  let bytes ← IO.getRandomBytes 16
  let digits := "0123456789abcdef".toList.toArray
  return bytes.toList.foldl (init := "") fun s b =>
    (s.push digits[b.toNat / 16]!).push digits[b.toNat % 16]!

def isId (s : String) : Bool :=
  s.length == 32 && s.all fun c => c.isDigit || ('a' ≤ c && c ≤ 'f')

/-- Saves a report. Returns `none` when the limit on stored reports is reached. -/
def save (settings : Settings) (engineVersion report : String) : IO (Option Saved) := do
  let id ← newId
  -- Each INSERT sees a fresh snapshot after acquiring the lock. The transaction releases it
  -- on commit or when the connection closes on failure, including across server processes.
  let connection ← Postgres.connect conninfo
  discard <| Postgres.execute connection "BEGIN ISOLATION LEVEL READ COMMITTED" #[]
  discard <| Postgres.execute connection "SELECT pg_advisory_xact_lock(720312)" #[]
  let rows ← Postgres.execute connection
    s!"INSERT INTO analyses (id, expires_at, engine_version, report) \
       SELECT $1, now() + make_interval(hours => $2::int), $3, $4::jsonb \
       WHERE (SELECT count(*) FROM analyses WHERE expires_at > now()) < $5::int \
       AND (SELECT coalesce(sum(pg_column_size(report)), 0) FROM analyses) + octet_length($4::text) <= $6::bigint \
       RETURNING {times}"
    #[id, toString settings.retentionHours, engineVersion, report, toString settings.maxStored,
      toString settings.maxStoredBytes]
  discard <| Postgres.execute connection "COMMIT" #[]
  match rows with
  | #[#[some createdAt, some expiresAt]] => return some { id, createdAt, expiresAt, report }
  | _ => return none

def find (id : String) : IO (Option Saved) := do
  let rows ← query
    s!"SELECT {times}, report::text FROM analyses WHERE id = $1 AND expires_at > now()" #[id]
  match rows with
  | #[#[some createdAt, some expiresAt, some report]] =>
    return some { id, createdAt, expiresAt, report }
  | _ => return none

/-- The findings of a saved report as JSON text. -/
def findings (id : String) : IO (Option String) := do
  let rows ← query
    "SELECT (report->'findings')::text FROM analyses WHERE id = $1 AND expires_at > now()" #[id]
  match rows with
  | #[#[some text]] => return some text
  | _ => return none

/-- Returns whether there was such a report. -/
def delete (id : String) : IO Bool := do
  let rows ← query "DELETE FROM analyses WHERE id = $1 AND expires_at > now() RETURNING 1" #[id]
  return !rows.isEmpty

/-- Deletes expired reports and returns their number. -/
def purge : IO Nat := do
  return (← query "DELETE FROM analyses WHERE expires_at <= now() RETURNING 1").size

/-- Same count and byte units used by the storage admission check. No report contents are read. -/
def usage : IO (Nat × Nat) := do
  let rows ← query "SELECT count(*) FILTER (WHERE expires_at > now()), coalesce(sum(pg_column_size(report)),0) FROM analyses"
  match rows with
  | #[#[some count, some bytes]] =>
    match count.toNat?, bytes.toNat? with
    | some n, some b => return (n, b)
    | _, _ => throw (.userError "Invalid storage usage")
  | _ => throw (.userError "Missing storage usage")

def ping : IO Unit := do
  discard <| query "SELECT 1 FROM analyses LIMIT 1"

end Server.Store
