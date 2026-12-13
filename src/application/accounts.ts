import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { Secret, TOTP } from 'otpauth';
import { Actor, Role, roles } from '../domain/policy';
import { AccessDenied, Conflict, InvalidInput } from '../domain/errors';
import { Cryptography, passwordHash, passwordMatches, sha256 } from '../infrastructure/crypto';
import { Database, one, Sql } from '../infrastructure/database';

type AccountState = 'active' | 'revoked' | 'deleted';
export type AccountAction = 'revoke' | 'reactivate' | 'delete';

interface Account extends Actor {
  password: string;
  otp_nonce: Buffer;
  otp_secret: Buffer;
  oidc_subject: string | null;
  state: AccountState;
}

export async function audit(sql: Sql, actor: string, action: string, resource: string, result: string) {
  await sql.query('INSERT INTO audit(username,action,resource,result) VALUES ($1,$2,$3,$4)',
    [actor, action, resource, result]);
}

export function makeTotp(username: string, secret: Secret): TOTP {
  return new TOTP({ issuer: 'SecureDocs Lite', label: username, secret, algorithm: 'SHA1', digits: 6, period: 30 });
}

@Injectable()
export class Accounts {
  private readonly dummy = passwordHash(randomBytes(24).toString('hex'));
  constructor(private readonly db: Database, private readonly crypto: Cryptography) {}

  async create(username: string, password: string, role: string, department: string, actor?: Actor,
    provision?: (username: string, password: string) => Promise<string>) {
    if (!/^[a-z0-9_.-]{3,40}$/.test(username) || password.length < 12 || password.length > 128 ||
        !roles.includes(role as Role) || department.length < 1 || department.length > 60) {
      throw new InvalidInput('Revisa el usuario, el departamento, el rol y la contraseña (12 a 128 caracteres).');
    }
    const secret = new Secret({ size: 20 });
    const encrypted = this.crypto.encrypt(Buffer.from(secret.base32), `totp:${username}`);
    const encoded = await passwordHash(password);
    await this.db.transaction(async (sql) => {
      if (!actor) {
        await sql.query('LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE');
        if (await one(sql, 'SELECT 1 FROM users LIMIT 1')) {
          throw new Conflict('La base de datos ya tiene usuarios.');
        }
      }
      const result = await sql.query(
        'INSERT INTO users(username,password,role,department,otp_nonce,otp_secret) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING',
        [username, encoded, role, department, encrypted.nonce, encrypted.ciphertext],
      );
      if (!result.rowCount) throw new InvalidInput('Ese usuario ya existe.');
      if (provision) {
        const subject = await provision(username, password);
        await sql.query('UPDATE users SET oidc_subject=$1 WHERE username=$2', [subject, username]);
      }
      await audit(sql, actor?.username ?? 'consola local', 'crear_usuario', username, 'permitido');
    });
    return secret;
  }

  async credentials(username: string, password: string) {
    if (await this.limited(username, 'credenciales')) return { blocked: true };
    const user = await one<Account>(this.db.pool, 'SELECT * FROM users WHERE username=$1', [username]);
    const valid = password.length <= 128 && await passwordMatches(password, user?.password ?? await this.dummy);
    const accepted = valid && user?.state === 'active' && !user.oidc_subject;
    await audit(this.db.pool, username || 'anónimo', 'credenciales', 'sesión', accepted ? 'MFA pendiente' : 'denegado');
    return { user: accepted ? user : undefined };
  }

  async confirm(userId: number, code: string): Promise<{ blocked?: boolean; token?: string }> {
    const user = await one<Account>(this.db.pool, 'SELECT * FROM users WHERE id=$1', [userId]);
    if (!user || user.state !== 'active' || user.oidc_subject) return {};
    if (await this.limited(user.username, 'inicio_sesion')) return { blocked: true };
    const timestamp = Date.now();
    const step = Math.floor(timestamp / 30000);
    const secret = Secret.fromBase32(this.crypto.decrypt(user.otp_nonce, user.otp_secret, `totp:${user.username}`).toString());
    const valid = /^[0-9]{6}$/.test(code) &&
      makeTotp(user.username, secret).validate({ token: code, timestamp, window: 0 }) === 0;
    return this.db.transaction(async (sql) => {
      if (valid) {
        const updated = await sql.query("UPDATE users SET last_step=$1 WHERE id=$2 AND last_step<$1 AND state='active' AND oidc_subject IS NULL", [step, user.id]);
        if (updated.rowCount) {
          const token = randomBytes(32).toString('base64url');
          await sql.query('DELETE FROM logins WHERE expires<=now()');
          await sql.query('INSERT INTO logins VALUES($1,$2,now()+interval \'30 minutes\')', [sha256(token), user.id]);
          await audit(sql, user.username, 'inicio_sesion', 'sesión', 'permitido');
          return { token };
        }
      }
      await audit(sql, user.username, 'inicio_sesion', 'sesión', 'denegado');
      return {};
    });
  }

  async actor(token: string, requireOidc = false): Promise<Actor | undefined> {
    return one<Actor>(this.db.pool,
      `SELECT u.id,u.username,u.role,u.department FROM users u JOIN logins l ON u.id=l."user"
        WHERE l.token=$1 AND l.expires>now() AND u.state='active' AND (NOT $2 OR u.oidc_subject IS NOT NULL)`,
      [sha256(token), requireOidc]);
  }

  async completeOidc(subject: string): Promise<string> {
    return this.db.transaction(async (sql) => {
      const user = await one<Actor>(sql, "SELECT id,username FROM users WHERE oidc_subject=$1 AND state='active' FOR UPDATE", [subject]);
      if (!user) throw new AccessDenied();
      const token = randomBytes(32).toString('base64url');
      await sql.query('DELETE FROM logins WHERE expires<=now()');
      await sql.query("INSERT INTO logins VALUES($1,$2,now()+interval '30 minutes')", [sha256(token), user.id]);
      await audit(sql, user.username, 'inicio_sesion', 'Keycloak', 'permitido');
      return token;
    });
  }

  async linkOidc(username: string, password: string, provision: () => Promise<string>) {
    await this.db.transaction(async (sql) => {
      const user = await one<Account>(sql,
        'SELECT * FROM users WHERE username=$1 FOR UPDATE', [username]);
      if (!user || user.state !== 'active' || !await passwordMatches(password, user.password)) {
        throw new InvalidInput('Las credenciales locales no coinciden.');
      }
      if (user.oidc_subject) return;
      const subject = await provision();
      await sql.query('UPDATE users SET oidc_subject=$1 WHERE id=$2', [subject, user.id]);
      await sql.query('DELETE FROM logins WHERE "user"=$1', [user.id]);
      await audit(sql, 'consola local', 'vincular_identidad', username, 'permitido');
    });
  }

  async logout(token: string, actor: Actor) {
    await this.db.transaction(async (sql) => {
      await sql.query('DELETE FROM logins WHERE token=$1', [sha256(token)]);
      await audit(sql, actor.username, 'cerrar_sesion', 'sesión', 'permitido');
    });
  }

  async list() {
    return (await this.db.pool.query<Actor & { state: AccountState }>(
      "SELECT id,username,role,department,state FROM users WHERE state<>'deleted' ORDER BY username",
    )).rows;
  }

  async update(actor: Actor, id: number, role: string, department: string) {
    if (actor.id === id) {
      await audit(this.db.pool, actor.username, 'actualizar_usuario', String(id), 'denegado');
      throw new AccessDenied();
    }
    if (!roles.includes(role as Role) || department.length < 1 || department.length > 60) {
      throw new InvalidInput('Revisa el rol y el departamento.');
    }
    await this.db.transaction(async (sql) => {
      await this.lockAdministration(sql, actor);
      const updated = await sql.query("UPDATE users SET role=$1,department=$2 WHERE id=$3 AND state<>'deleted'", [role, department, id]);
      if (!updated.rowCount) throw new InvalidInput('La cuenta no existe.');
      await sql.query('DELETE FROM logins WHERE "user"=$1', [id]);
      await audit(sql, actor.username, 'actualizar_usuario', String(id), 'permitido');
    });
  }

  async changeAccess(actor: Actor, id: number, action: AccountAction) {
    const states: Record<AccountAction, AccountState> = {
      revoke: 'revoked', reactivate: 'active', delete: 'deleted',
    };
    const events = { revoke: 'revocar_usuario', reactivate: 'reactivar_usuario', delete: 'eliminar_usuario' };
    if (actor.id === id) {
      await audit(this.db.pool, actor.username, events[action], String(id), 'denegado');
      throw new AccessDenied();
    }
    await this.db.transaction(async (sql) => {
      await this.lockAdministration(sql, actor);
      const user = await one<{ state: AccountState }>(sql, 'SELECT state FROM users WHERE id=$1 FOR UPDATE', [id]);
      if (!user || (user.state === 'deleted' && action !== 'delete')) {
        throw new InvalidInput('La cuenta no existe.');
      }
      const next = states[action];
      if (user.state === next) return;
      await sql.query('UPDATE users SET state=$1 WHERE id=$2', [next, id]);
      await sql.query('DELETE FROM logins WHERE "user"=$1', [id]);
      if (action === 'delete') {
        await sql.query('UPDATE users SET password=$1,otp_nonce=$2,otp_secret=$2 WHERE id=$3', ['', Buffer.alloc(0), id]);
        await sql.query('DELETE FROM grants WHERE "user"=$1', [id]);
      }
      await audit(sql, actor.username, events[action], String(id), 'permitido');
    });
  }

  private async lockAdministration(sql: Sql, actor: Actor) {
    await sql.query("SELECT pg_advisory_xact_lock(hashtext('securedocs_accounts'))");
    if (!await one(sql, "SELECT id FROM users WHERE id=$1 AND role='administrador' AND state='active' FOR UPDATE", [actor.id])) {
      throw new AccessDenied();
    }
  }

  async auditLog(before?: number) {
    return (await this.db.pool.query('SELECT * FROM audit WHERE ($1::integer IS NULL OR id<$1) ORDER BY id DESC LIMIT 101', [before ?? null])).rows;
  }

  private async limited(username: string, action: string): Promise<boolean> {
    const row = await one<{ count: number }>(this.db.pool,
      "SELECT count(*)::integer AS count FROM audit WHERE username=$1 AND action=$2 AND result='denegado' AND time>=now()-interval '5 minutes'",
      [username, action]);
    return (row?.count ?? 0) >= 5;
  }
}
