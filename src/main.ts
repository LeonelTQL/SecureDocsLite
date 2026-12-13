import 'reflect-metadata';
import { ArgumentsHost, Catch, ExceptionFilter, HttpException } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { NextFunction, Response } from 'express';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ServerOptions } from 'node:https';
import { Accounts } from './application/accounts';
import { AccessDenied, Conflict, InvalidInput } from './domain/errors';
import { render } from './http/controller';
import { fresh, readSession, WebRequest, writeSession } from './http/session';
import { keycloakProxy } from './http/keycloak-proxy';
import { dataDir } from './infrastructure/crypto';
import { Database } from './infrastructure/database';
import { importLegacy, verifyLegacyKeys } from './infrastructure/legacy';
import { Keycloak } from './infrastructure/keycloak';
import { AppModule } from './module';

@Catch()
class ErrorPage implements ExceptionFilter {
  catch(error: unknown, host: ArgumentsHost) {
    const context = host.switchToHttp();
    const status = error instanceof HttpException ? error.getStatus() : error instanceof InvalidInput ? 400
      : error instanceof AccessDenied ? 403 : error instanceof Conflict ? 409 : 500;
    const messages: Record<number, string> = {
      403: 'Acceso denegado.', 404: 'Recurso no disponible.',
      413: 'El archivo supera el límite.', 500: 'Ocurrió un error interno.',
    };
    if (status === 500) console.error(error);
    const message = messages[status] ?? (error instanceof Error ? error.message : 'Solicitud inválida.');
    const response = context.getResponse<Response>();
    const request = context.getRequest<WebRequest>();
    if (request.headers.accept === 'application/json') {
      response.status(status).json({ message });
      return;
    }
    render(request, response, 'message', status, { message });
  }
}

async function start() {
  verifyLegacyKeys();
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const key = join(dataDir, 'localhost.key');
  const cert = join(dataDir, 'localhost.crt');
  if (!existsSync(key) || !existsSync(cert)) {
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-sha256', '-days', '365',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', key, '-out', cert,
    ], { stdio: 'pipe' });
  }
  const httpsOptions = { key: readFileSync(key), cert: readFileSync(cert), minVersion: 'TLSv1.2' } satisfies ServerOptions;
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { httpsOptions });
  app.enableShutdownHooks();
  await app.get(Database).migrate();
  if (await importLegacy(app.get(Database))) console.log('Datos SQLite importados a PostgreSQL.');
  const accounts = app.get(Accounts);
  const keycloak = app.get(Keycloak);
  app.getHttpAdapter().getInstance().disable('x-powered-by');
  if (keycloak.enabled) {
    const origin = new URL(keycloak.publicUrl!);
    app.use((req: WebRequest, res: Response, next: NextFunction) => {
      if (req.headers.host === origin.host) return next();
      if (req.method !== 'GET' || !req.url.startsWith('/') || req.url.startsWith('//')) return res.sendStatus(400);
      return res.redirect(origin.origin + req.url);
    });
    app.use(keycloakProxy(keycloak));
  }
  app.useStaticAssets(join(process.cwd(), 'static'), { prefix: '/static/' });
  app.use(async (req: WebRequest, res: Response, next: NextFunction) => {
    res.set({
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    });
    const session = readSession(req);
    req.securedocs = session ?? fresh();
    if (!session) writeSession(res, req.securedocs);
    if (session?.token) req.actor = await accounts.actor(session.token, keycloak.enabled);
    next();
  });
  app.useGlobalFilters(new ErrorPage());
  await app.listen(8443, process.env.SECUREDOCS_BIND ?? '127.0.0.1');
}

void start().catch((error) => {
  console.error(error);
  process.exit(1);
});
