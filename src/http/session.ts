import { createHmac, randomBytes } from 'node:crypto';
import { Request, Response } from 'express';
import { Actor } from '../domain/policy';
import { equal, sessionKey } from '../infrastructure/crypto';
import type { Challenge } from '../infrastructure/keycloak';

export interface Session {
  csrf: string;
  token?: string;
  pending?: { id: number; expires: number };
  oidc?: Challenge;
}

export type WebRequest = Request & { securedocs: Session; actor?: Actor };
const cookie = '__Host-securedocs';
let key: Buffer;

function mac(body: string) {
  key ??= sessionKey();
  return createHmac('sha256', key).update(body).digest('base64url');
}

export function fresh(): Session {
  return { csrf: randomBytes(32).toString('base64url') };
}

export function readSession(req: Request): Session | undefined {
  const value = req.headers.cookie?.split(';').map((item) => item.trim()).find((item) => item.startsWith(cookie + '='));
  if (!value) return undefined;
  const [body, signature] = value.slice(cookie.length + 1).split('.');
  if (!signature || !equal(signature, mac(body))) return undefined;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Session;
  } catch {
    return undefined;
  }
}

export function writeSession(res: Response, session: Session) {
  const body = Buffer.from(JSON.stringify(session)).toString('base64url');
  res.cookie(cookie, `${body}.${mac(body)}`, {
    secure: true, httpOnly: true, sameSite: 'strict', path: '/', maxAge: 30 * 60 * 1000,
  });
}
