import { Injectable } from '@nestjs/common';
import {
  constants, createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  generateKeyPairSync, randomBytes, scrypt, sign, timingSafeEqual, verify,
} from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const dataDir = process.env.SECUREDOCS_DATA_DIR ?? 'instance';

function localKey(name: string, make: () => Buffer): Buffer {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const path = join(dataDir, name);
  try {
    return readFileSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  try {
    writeFileSync(path, make(), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
  return readFileSync(path);
}

export function equal(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function sha256(content: Buffer | string): string {
  return createHash('sha256').update(content).digest('hex');
}

function derive(password: string, salt: string, N: number, r: number, p: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, 64, { N, r, p, maxmem: 128 * 1024 * 1024 }, (error, digest) => {
      if (error) reject(error);
      else resolve(digest);
    });
  });
}

export async function passwordHash(password: string): Promise<string> {
  const salt = randomBytes(16).toString('hex');
  const digest = await derive(password, salt, 32768, 8, 1);
  return `scrypt:32768:8:1$${salt}$${digest.toString('hex')}`;
}

export async function passwordMatches(password: string, encoded: string): Promise<boolean> {
  const [algorithm, salt, expected] = encoded.split('$');
  if (algorithm !== 'scrypt:32768:8:1' || !salt || !expected) return false;
  return equal((await derive(password, salt, 32768, 8, 1)).toString('hex'), expected);
}

@Injectable()
export class Cryptography {
  private readonly aesKey = localKey('storage.key', () => randomBytes(32));
  private readonly signingKey = createPrivateKey(localKey('rsa.pem', () => Buffer.from(generatePrivateKey())));
  private readonly publicKey = createPublicKey(this.signingKey);

  encrypt(content: Buffer, context: string): { nonce: Buffer; ciphertext: Buffer } {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.aesKey, nonce);
    cipher.setAAD(Buffer.from(context));
    const body = Buffer.concat([cipher.update(content), cipher.final()]);
    return { nonce, ciphertext: Buffer.concat([body, cipher.getAuthTag()]) };
  }

  decrypt(nonce: Buffer, ciphertext: Buffer, context: string): Buffer {
    const decipher = createDecipheriv('aes-256-gcm', this.aesKey, nonce);
    decipher.setAAD(Buffer.from(context));
    decipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
  }

  sign(content: Buffer): Buffer {
    return sign('sha256', content, {
      key: this.signingKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
    });
  }

  verify(content: Buffer, signature: Buffer): boolean {
    return verify('sha256', content, {
      key: this.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32,
    }, signature);
  }
}

export function sessionKey(): Buffer {
  return localKey('session.key', () => randomBytes(32));
}

function generatePrivateKey(): string {
  return generateKeyPairSync('rsa', {
    modulusLength: 3072,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  }).privateKey;
}
