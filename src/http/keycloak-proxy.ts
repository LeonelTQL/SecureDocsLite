import { NextFunction, Request, Response } from 'express';
import { request } from 'node:http';
import { Transform } from 'node:stream';
import { Keycloak } from '../infrastructure/keycloak';

function loginStyles() {
  const link = Buffer.from('<link rel="stylesheet" href="/static/keycloak.css"><link rel="stylesheet" href="/static/appearance.css"><link rel="icon" href="/static/brand.png" type="image/png"><script src="/static/appearance.js"></script>');
  const end = Buffer.from('</head>');
  let head = Buffer.alloc(0);
  let sent = false;
  return new Transform({
    transform(chunk: Buffer, _encoding, done) {
      if (sent) return done(null, chunk);
      head = Buffer.concat([head, chunk]);
      const index = head.indexOf(end);
      if (index !== -1 || head.length >= 65536) {
        sent = true;
        this.push(index < 0 ? head : Buffer.concat([head.subarray(0, index), link, head.subarray(index)]));
        head = Buffer.alloc(0);
      }
      done();
    },
    flush(done) {
      done(null, head);
    },
  });
}

export function keycloakProxy(keycloak: Keycloak) {
  const origin = new URL(keycloak.publicUrl!);
  const upstream = new URL(keycloak.internal!);
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.url.startsWith('/idp/')) return next();
    const url = new URL(req.url, origin);
    const realmPath = /^\/idp\/(resources\/|realms\/securedocs(?:\/(?:protocol\/openid-connect\/|login-actions\/|\.well-known\/|session\/)|\/?$))/;
    const adminPath = /^\/idp\/admin\/(securedocs\/console|realms\/securedocs)(?:\/|$)/;
    const adminRead = (req.method === 'GET' || req.method === 'HEAD') &&
      /^\/idp\/admin\/(realms|serverinfo)\/?$/.test(url.pathname);
    if (!(realmPath.test(url.pathname) || adminPath.test(url.pathname) || adminRead) ||
        /%(?:2e|2f|5c|25|3b)|[;\\]/i.test(url.pathname)) {
      res.sendStatus(404);
      return;
    }
    const headers = {
      ...req.headers,
      host: upstream.host,
      forwarded: undefined,
      'x-forwarded-for': req.socket.remoteAddress,
      'x-forwarded-host': origin.hostname,
      'x-forwarded-port': origin.port || '443',
      'x-forwarded-proto': 'https',
      'x-forwarded-prefix': undefined,
      'accept-encoding': 'identity',
      cookie: req.headers.cookie?.split(';').filter((cookie) => !cookie.trim().startsWith('__Host-securedocs=')).join(';'),
    };
    const cleanHeaders = Object.fromEntries(Object.entries(headers).filter(([, value]) => value !== undefined));
    const outgoing = request({
      hostname: upstream.hostname, port: upstream.port, method: req.method,
      path: url.pathname + url.search, headers: cleanHeaders, timeout: 15000,
    }, (response) => {
      const responseHeaders = { ...response.headers };
      const html = req.method !== 'HEAD' && url.pathname.startsWith('/idp/realms/securedocs/') &&
        responseHeaders['content-type']?.startsWith('text/html') && !responseHeaders['content-encoding'];
      if (html) {
        delete responseHeaders['content-length'];
        delete responseHeaders.etag;
      }
      res.writeHead(response.statusCode ?? 502, responseHeaders);
      if (html) response.pipe(loginStyles()).pipe(res);
      else response.pipe(res);
    });
    outgoing.on('timeout', () => outgoing.destroy());
    outgoing.on('error', () => {
      if (!res.headersSent) res.status(502).send('Keycloak no está disponible.');
      else res.destroy();
    });
    req.pipe(outgoing);
  };
}
