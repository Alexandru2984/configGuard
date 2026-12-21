/*
 * Minimal bridge from Lean to libpq: open a connection and run one parameterized statement.
 *
 * It holds no SQL and no policy logic. All values are passed as text parameters, never spliced into
 * the statement. Errors carry only the SQLSTATE, because server messages can quote row contents.
 */
#include <lean/lean.h>
#include <libpq-fe.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static lean_external_class *connection_class = NULL;
static pthread_once_t connection_class_once = PTHREAD_ONCE_INIT;

static void connection_finalize(void *conn) { PQfinish((PGconn *)conn); }

static void connection_foreach(void *conn, b_lean_obj_arg fn) {
  (void)conn;
  (void)fn;
}

static void register_connection_class(void) {
  connection_class = lean_register_external_class(connection_finalize, connection_foreach);
}

static lean_obj_res io_error(const char *message) {
  return lean_io_result_mk_error(lean_mk_io_user_error(lean_mk_string(message)));
}

LEAN_EXPORT lean_obj_res configguard_pg_connect(b_lean_obj_arg conninfo) {
  if (!PQisthreadsafe()) return io_error("libpq is not thread-safe");
  pthread_once(&connection_class_once, register_connection_class);
  PGconn *conn = PQconnectdb(lean_string_cstr(conninfo));
  if (PQstatus(conn) != CONNECTION_OK) {
    PQfinish(conn);
    return io_error("connection failed");
  }
  return lean_io_result_mk_ok(lean_alloc_external(connection_class, conn));
}

/* Copies a result into `Array (Array (Option String))`. */
static lean_obj_res rows_of(const PGresult *result) {
  int rows = PQntuples(result);
  int columns = PQnfields(result);
  lean_object *out = lean_alloc_array(rows, rows);
  for (int r = 0; r < rows; r++) {
    lean_object *row = lean_alloc_array(columns, columns);
    for (int c = 0; c < columns; c++) {
      lean_object *cell = lean_box(0); /* none */
      if (!PQgetisnull(result, r, c)) {
        cell = lean_alloc_ctor(1, 1, 0); /* some */
        lean_ctor_set(cell, 0, lean_mk_string(PQgetvalue(result, r, c)));
      }
      lean_array_set_core(row, c, cell);
    }
    lean_array_set_core(out, r, row);
  }
  return out;
}

LEAN_EXPORT lean_obj_res configguard_pg_execute(b_lean_obj_arg connection, b_lean_obj_arg sql,
                                                b_lean_obj_arg params) {
  PGconn *conn = (PGconn *)lean_get_external_data(connection);
  size_t count = lean_array_size(params);
  if (count > USHRT_MAX) return io_error("too many parameters");

  const char **values = NULL;
  if (count > 0) {
    values = malloc(count * sizeof *values);
    if (values == NULL) return io_error("out of memory");
    for (size_t i = 0; i < count; i++) {
      values[i] = lean_string_cstr(lean_array_get_core(params, i));
    }
  }
  PGresult *result =
      PQexecParams(conn, lean_string_cstr(sql), (int)count, NULL, values, NULL, NULL, 0);
  free(values);

  ExecStatusType status = PQresultStatus(result);
  lean_obj_res out;
  if (status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK) {
    out = lean_io_result_mk_ok(rows_of(result));
  } else {
    const char *state = PQresultErrorField(result, PG_DIAG_SQLSTATE);
    char message[64];
    snprintf(message, sizeof message, "statement failed (SQLSTATE %.5s)", state ? state : "none");
    out = io_error(message);
  }
  PQclear(result);
  return out;
}
