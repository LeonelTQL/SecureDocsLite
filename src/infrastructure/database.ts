import { Injectable, OnApplicationShutdown } from '@nestjs/common';
import { readFileSync, readdirSync } from 'node:fs';
import { Pool, PoolClient, QueryResultRow } from 'pg';

export type Sql = Pool | PoolClient;

@Injectable()
export class Database implements OnApplicationShutdown {
  readonly pool = new Pool({
    password: process.env.PGPASSWORD ??
      (process.env.PGPASSWORD_FILE && readFileSync(process.env.PGPASSWORD_FILE, 'utf8').trim()),
  });

  async migrate(): Promise<void> {
    await this.transaction(async (sql) => {
      await sql.query("SELECT pg_advisory_xact_lock(hashtext('securedocs_schema'))");
      await sql.query('CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY)');
      const files = readdirSync('migrations').filter((file) => /^\d+_.+\.sql$/.test(file)).sort();
      for (const file of files) {
        const version = file.split('_')[0];
        const applied = await one(sql, 'SELECT version FROM schema_migrations WHERE version=$1', [version]);
        if (!applied) {
          await sql.query(readFileSync(`migrations/${file}`, 'utf8'));
          await sql.query('INSERT INTO schema_migrations(version) VALUES ($1)', [version]);
        }
      }
    });
  }

  async transaction<T>(work: (sql: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await work(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async onApplicationShutdown(): Promise<void> {
    await this.pool.end();
  }
}

export async function one<T extends QueryResultRow>(sql: Sql, statement: string, args: unknown[] = []): Promise<T | undefined> {
  return (await sql.query<T>(statement, args)).rows[0];
}
