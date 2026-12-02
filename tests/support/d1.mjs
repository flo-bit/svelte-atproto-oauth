import { DatabaseSync } from 'node:sqlite';

/**
 * A D1 database for Node tests: the `prepare().bind().all()` and `batch()` surface the library
 * uses, on an in-memory SQLite. Like D1, each statement is atomic and a batch is one transaction.
 * Not D1: no network, no replicas, no limits. tests/workerd-sessions.mjs runs the real one.
 *
 * `intercept(statements, run)` replaces execution, to fail a query before it ran or to lose the
 * reply of one that did. `queries` lists the SQL of every call (a batch is one call, as billed).
 */
export function fakeD1() {
	const sqlite = new DatabaseSync(':memory:');
	const db = {
		sqlite,
		queries: [],
		intercept: null,
		/** Called before every query: lets a test view write its edits back first. */
		sync: null,
		prepare: (sql) => statement(sql, []),
		batch: (statements) => execute(statements)
	};
	const statement = (sql, values) => ({
		sql,
		values,
		bind: (...next) => statement(sql, next),
		all: async () => (await execute([{ sql, values }]))[0]
	});
	async function execute(statements) {
		// A real query is a network round trip: never answer in the caller's own turn.
		await new Promise((resolve) => setImmediate(resolve));
		const run = () => {
			db.sync?.();
			db.queries.push(statements.map((s) => s.sql).join(';\n'));
			sqlite.exec('BEGIN');
			try {
				const out = statements.map((s) => ({
					success: true,
					meta: {},
					results: sqlite.prepare(s.sql).all(...s.values).map((row) => ({ ...row }))
				}));
				sqlite.exec('COMMIT');
				return out;
			} catch (e) {
				sqlite.exec('ROLLBACK');
				// The shape of a real D1 error, statement text included.
				throw new Error(`D1_ERROR: ${e.message}: SQLITE_ERROR`);
			}
		};
		return db.intercept ? db.intercept(statements, run) : run();
	}
	return db;
}

/** A D1 read-replica session, as `db.withSession()` returns it: recognizable by `getBookmark`. */
export function fakeD1Session(db) {
	return { prepare: db.prepare, batch: db.batch, getBookmark: () => 'TEST-bookmark' };
}
