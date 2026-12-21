/-!
# PostgreSQL access

Bindings for `native/pg.c`. Calls block, so they must run on dedicated threads. Connection
parameters and credentials come from the standard `PG*` environment variables and the password file,
which libpq reads itself; this program never sees the password.
-/

namespace Server.Postgres

private opaque ConnectionPointed : NonemptyType

/-- An open connection, closed when the last reference disappears. Not for concurrent use. -/
def Connection : Type := ConnectionPointed.type

instance : Nonempty Connection := ConnectionPointed.property

/-- Opens a connection with a libpq connection string. -/
@[extern "configguard_pg_connect"]
opaque connect (conninfo : @& String) : IO Connection

/-- Runs one statement with text parameters `$1`, `$2`, … and returns the rows. -/
@[extern "configguard_pg_execute"]
opaque execute (connection : @& Connection) (sql : @& String) (params : @& Array String) :
    IO (Array (Array (Option String)))

end Server.Postgres
