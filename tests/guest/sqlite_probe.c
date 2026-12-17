typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

extern int sqlite3_open(const char *, sqlite3 **);
extern int sqlite3_close(sqlite3 *);
extern int sqlite3_exec(sqlite3 *, const char *, int (*)(void *, int, char **, char **), void *, char **);
extern int sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
extern int sqlite3_step(sqlite3_stmt *);
extern int sqlite3_column_int(sqlite3_stmt *, int);
extern const unsigned char *sqlite3_column_text(sqlite3_stmt *, int);
extern int sqlite3_finalize(sqlite3_stmt *);
extern int strcmp(const char *, const char *);
extern int puts(const char *);

int main(void) {
    sqlite3 *db = 0;
    if (sqlite3_open("/probe.db", &db) != 0 || !db) return 1;
    const char *sql =
        "CREATE TABLE kv (id INTEGER PRIMARY KEY, name TEXT, val INTEGER);"
        "INSERT INTO kv VALUES (1, 'alpha', 20), (2, 'beta', 23);";
    if (sqlite3_exec(db, sql, 0, 0, 0) != 0) return 2;

    sqlite3_stmt *stmt = 0;
    if (sqlite3_prepare_v2(db, "SELECT SUM(val), COUNT(*) FROM kv;", -1, &stmt, 0) != 0) return 3;
    if (sqlite3_step(stmt) != 100) return 4; // SQLITE_ROW
    int sum = sqlite3_column_int(stmt, 0);
    int cnt = sqlite3_column_int(stmt, 1);
    sqlite3_finalize(stmt);

    if (sqlite3_prepare_v2(db, "SELECT name FROM kv WHERE id = 2;", -1, &stmt, 0) != 0) return 5;
    if (sqlite3_step(stmt) != 100) return 6;
    const char *name = (const char *)sqlite3_column_text(stmt, 0);
    int ok = name && strcmp(name, "beta") == 0;
    sqlite3_finalize(stmt);

    if (sqlite3_close(db) != 0) return 7;
    if (sum != 43 || cnt != 2 || !ok) return 8;
    return puts("stock sqlite3") < 0 ? 9 : 43;
}
