import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { dataDir } from './crypto';
import { Database, one } from './database';

const tables = {
  users: ['id', 'username', 'password', 'role', 'department', 'otp_nonce', 'otp_secret', 'last_step'],
  documents: ['id', 'filename', 'owner', 'department', 'classification', 'nonce', 'ciphertext', 'digest', 'signature', 'signer', 'created'],
  grants: ['document', 'user'],
  audit: ['id', 'time', 'username', 'action', 'resource', 'result'],
} as const;

export async function importLegacy(db: Database): Promise<boolean> {
  const source = join(dataDir, 'securedocs.sqlite3');
  if (!existsSync(source)) return false;
  return db.transaction(async (sql) => {
    await sql.query("SELECT pg_advisory_xact_lock(hashtext('securedocs_legacy'))");
    if (await one(sql, 'SELECT source FROM data_imports WHERE source=$1', ['securedocs.sqlite3'])) return false;
    const sqlite = new DatabaseSync(source, { readOnly: true });
    try {
      sqlite.exec('BEGIN');
      const count = sqlite.prepare('SELECT count(*) AS total FROM users').get()?.total;
      const auditCount = sqlite.prepare('SELECT count(*) AS total FROM audit').get()?.total;
      if (!count && !auditCount) return false;
      await sql.query('LOCK TABLE users, documents, grants, audit IN SHARE ROW EXCLUSIVE MODE');
      if (await one(sql, 'SELECT id FROM users LIMIT 1') || await one(sql, 'SELECT id FROM audit LIMIT 1')) {
        throw new Error('PostgreSQL contiene datos. La importación SQLite requiere una base vacía.');
      }
      for (const [table, fields] of Object.entries(tables)) {
        const columns = fields.map((field) => `"${field}"`).join(',');
        const parameters = fields.map((_, index) => '$' + (index + 1)).join(',');
        for (const row of sqlite.prepare(`SELECT ${columns} FROM ${table}`).iterate()) {
          await sql.query(`INSERT INTO ${table}(${columns}) VALUES(${parameters})`,
            fields.map((field) => {
              const value = row[field];
              return value instanceof Uint8Array ? Buffer.from(value) : value;
            }));
        }
      }
      for (const table of ['users', 'audit']) {
        await sql.query(`SELECT setval(pg_get_serial_sequence('${table}', 'id'), COALESCE(max(id), 1), count(*)>0) FROM ${table}`);
      }
      await sql.query('INSERT INTO data_imports(source) VALUES($1)', ['securedocs.sqlite3']);
      return true;
    } finally {
      sqlite.close();
    }
  });
}

export function verifyLegacyKeys(): void {
  const source = join(dataDir, 'securedocs.sqlite3');
  if (!existsSync(source)) return;
  const sqlite = new DatabaseSync(source, { readOnly: true });
  try {
    const user = sqlite.prepare('SELECT id FROM users LIMIT 1').get();
    if (user && ['storage.key', 'rsa.pem'].some((file) => !existsSync(join(dataDir, file)))) {
      throw new Error('La base SQLite requiere las claves AES y RSA del volumen anterior.');
    }
  } finally {
    sqlite.close();
  }
}
