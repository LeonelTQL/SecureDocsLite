import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { Actor, canRead, classes, Classification, DocumentMetadata } from '../domain/policy';
import { Cryptography, equal, sha256 } from '../infrastructure/crypto';
import { Database, one } from '../infrastructure/database';
import { audit } from './accounts';
import { AccessDenied, Conflict, InvalidInput } from '../domain/errors';

interface DocumentRecord extends DocumentMetadata {
  nonce: Buffer;
  ciphertext: Buffer;
  digest: string;
  signature: Buffer | null;
  signer: number | null;
  explicit: boolean;
}

export const MAX_FILE = 5 * 1024 * 1024;

interface Upload {
  filename: string;
  content: Buffer;
}

function validateTxt(file: Upload | undefined): Upload {
  if (!file || file.filename.length > 160 || !/\.txt$/i.test(file.filename) ||
      file.content.length < 1 || file.content.length > MAX_FILE) {
    throw new InvalidInput('Selecciona un TXT UTF-8 no vacío de hasta 5 MiB.');
  }
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(file.content);
  } catch {
    throw new InvalidInput('El archivo TXT debe estar codificado en UTF-8.');
  }
  return file;
}

@Injectable()
export class Documents {
  constructor(private readonly db: Database, private readonly crypto: Cryptography) {}

  async list(actor: Actor) {
    const result = await this.db.pool.query<DocumentMetadata>(
      `SELECT d.id,d.filename,d.owner,d.department,d.classification,d.created
       FROM documents d LEFT JOIN grants g ON d.id=g.document AND g."user"=$1
       WHERE g."user" IS NOT NULL OR ($2='empleado' AND d.department=$3 AND (d.owner=$1 OR d.classification='interno'))
       ORDER BY d.created DESC`, [actor.id, actor.role, actor.department]);
    return result.rows;
  }

  async create(actor: Actor, file: Upload | undefined, classification: string) {
    if (!classes.includes(classification as Classification)) {
      throw new InvalidInput('Selecciona un TXT UTF-8 de hasta 5 MiB y una clasificación válida.');
    }
    const { filename: originalName, content } = validateTxt(file);
    const filename = originalName.replace(/[^A-Za-z0-9_.-]/g, '_');
    const id = randomBytes(16).toString('hex');
    const encrypted = this.crypto.encrypt(content, `document:${id}`);
    await this.db.transaction(async (sql) => {
      await sql.query(
        'INSERT INTO documents(id,filename,owner,department,classification,nonce,ciphertext,digest,created) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())',
        [id, filename, actor.id, actor.department, classification, encrypted.nonce, encrypted.ciphertext, sha256(content)],
      );
      await audit(sql, actor.username, 'cargar', id, 'permitido');
    });
    return id;
  }

  async detail(actor: Actor | undefined, id: string) {
    const doc = await this.lookup(actor, id, 'consultar');
    const owner = await one(this.db.pool, 'SELECT username FROM users WHERE id=$1', [doc.owner]);
    const signer = doc.signer && await one(this.db.pool, 'SELECT username FROM users WHERE id=$1', [doc.signer]);
    const canShare = actor!.id === doc.owner && actor!.role === 'empleado';
    const [grants, recipients] = canShare ? await Promise.all([
      this.db.pool.query(
        'SELECT u.id,u.username FROM grants g JOIN users u ON g."user"=u.id WHERE g.document=$1 ORDER BY u.username', [id],
      ).then((result) => result.rows),
      this.db.pool.query(
        `SELECT u.username,u.department FROM users u
         WHERE u.id<>$2 AND u.state='active'
           AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.document=$1 AND g."user"=u.id)
         ORDER BY u.username`, [id, doc.owner],
      ).then((result) => result.rows),
    ]) : [[], []];
    await audit(this.db.pool, actor!.username, 'consultar', id, 'permitido');
    return { doc, owner, signer, grants, recipients };
  }

  async download(actor: Actor | undefined, id: string) {
    const doc = await this.lookup(actor, id, 'descargar');
    const content = await this.checked(actor!, doc, 'descargar');
    await audit(this.db.pool, actor!.username, 'descargar', id, 'permitido');
    return { filename: doc.filename, content };
  }

  async share(actor: Actor | undefined, id: string, username: string) {
    await this.requireOwner(actor, id, 'compartir');
    await this.db.transaction(async (sql) => {
      if (!await one(sql, 'SELECT id FROM documents WHERE id=$1 FOR KEY SHARE', [id])) {
        throw new InvalidInput('El documento ya no está disponible.');
      }
      const target = await one<{ id: number }>(sql,
        "SELECT id FROM users WHERE username=$1 AND id<>$2 AND state='active' FOR SHARE", [username, actor!.id]);
      if (!target) throw new InvalidInput('Selecciona otra cuenta activa.');
      await sql.query('INSERT INTO grants VALUES($1,$2) ON CONFLICT DO NOTHING', [id, target.id]);
      await audit(sql, actor!.username, 'compartir', id, 'permitido');
    });
  }

  async delete(actor: Actor | undefined, id: string) {
    const deleted = await this.db.transaction(async (sql) => {
      const result = actor && await sql.query('DELETE FROM documents WHERE id=$1 AND owner=$2', [id, actor.id]);
      const allowed = Boolean(result?.rowCount);
      await audit(sql, actor?.username ?? 'anónimo', 'eliminar_documento', id, allowed ? 'permitido' : 'denegado');
      return allowed;
    });
    if (!deleted) throw new AccessDenied();
  }

  async revoke(actor: Actor | undefined, id: string, target: number) {
    await this.requireOwner(actor, id, 'revocar');
    await this.db.transaction(async (sql) => {
      await sql.query('DELETE FROM grants WHERE document=$1 AND "user"=$2', [id, target]);
      await audit(sql, actor!.username, 'revocar', id, 'permitido');
    });
  }

  async sign(actor: Actor, id: string) {
    const doc = await this.lookup(actor, id, 'firmar');
    const content = await this.checked(actor, doc, 'firmar');
    return this.db.transaction(async (sql) => {
      const updated = await sql.query('UPDATE documents SET signature=$1,signer=$2 WHERE id=$3 AND signature IS NULL',
        [this.crypto.sign(content), actor.id, id]);
      await audit(sql, actor.username, 'firmar', id, updated.rowCount ? 'permitido' : 'ya firmado');
      return Boolean(updated.rowCount);
    });
  }

  async verify(actor: Actor | undefined, id: string, copy?: { file?: Upload }) {
    const action = copy ? 'verificar_copia' : 'verificar';
    const doc = await this.lookup(actor, id, action);
    const content = copy ? validateTxt(copy.file).content : await this.decrypt(actor!, doc, action);
    const hashOk = equal(sha256(content), doc.digest);
    const signatureOk = doc.signature ? this.crypto.verify(content, doc.signature) : undefined;
    const valid = hashOk && signatureOk !== false;
    const message = `${hashOk ? 'SHA-256 coincide' : 'SHA-256 no coincide'} · ${
      signatureOk === undefined ? 'sin firma RSA' : signatureOk ? 'firma RSA válida' : 'firma RSA inválida'}`;
    await audit(this.db.pool, actor!.username, action, id, `${valid ? 'permitido' : 'fallido'} | ${message}`);
    return { valid, message, hashOk, signatureOk: signatureOk ?? null };
  }

  private async lookup(actor: Actor | undefined, id: string, action: string): Promise<DocumentRecord> {
    const row = actor && await one<DocumentRecord>(this.db.pool,
      'SELECT d.*,EXISTS(SELECT 1 FROM grants WHERE document=d.id AND "user"=$2) AS explicit FROM documents d WHERE id=$1',
      [id, actor.id]);
    if (!actor || !row || !canRead(actor, row, row.explicit)) {
      await audit(this.db.pool, actor?.username ?? 'anónimo', action, id, 'denegado');
      throw new AccessDenied();
    }
    return row;
  }

  private async requireOwner(actor: Actor | undefined, id: string, action: string) {
    const doc = await this.lookup(actor, id, action);
    if (actor?.role !== 'empleado' || actor.id !== doc.owner) {
      await audit(this.db.pool, actor?.username ?? 'anónimo', action, id, 'denegado');
      throw new AccessDenied();
    }
  }

  private async decrypt(actor: Actor, doc: DocumentRecord, action: string) {
    try {
      return this.crypto.decrypt(doc.nonce, doc.ciphertext, `document:${doc.id}`);
    } catch {
      await audit(this.db.pool, actor.username, action, doc.id, 'etiqueta AES-GCM inválida');
      throw new Conflict('La verificación criptográfica falló.');
    }
  }

  private async checked(actor: Actor, doc: DocumentRecord, action: string) {
    const content = await this.decrypt(actor, doc, action);
    if (!equal(sha256(content), doc.digest)) {
      await audit(this.db.pool, actor.username, action, doc.id, 'SHA-256 no coincide');
      throw new Conflict('La verificación criptográfica falló.');
    }
    return content;
  }
}
