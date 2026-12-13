import {
  Controller, ForbiddenException, Get, Param, Post, Req, Res, UploadedFile, UseInterceptors,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { Response } from 'express';
import * as nunjucks from 'nunjucks';
import QRCode from 'qrcode';
import { Accounts, audit, makeTotp } from '../application/accounts';
import { Documents, MAX_FILE } from '../application/documents';
import { InvalidInput } from '../domain/errors';
import { Actor, classes, Role, roles } from '../domain/policy';
import { equal } from '../infrastructure/crypto';
import { Database } from '../infrastructure/database';
import { Keycloak } from '../infrastructure/keycloak';
import { fresh, WebRequest, writeSession } from './session';

const template = nunjucks.configure('views', { autoescape: true });
const auditTimeZone = 'America/Guayaquil';
const auditDate = new Intl.DateTimeFormat('es-EC', {
  timeZone: auditTimeZone, day: 'numeric', month: 'short', year: 'numeric',
});
const auditTime = new Intl.DateTimeFormat('es-EC', {
  timeZone: auditTimeZone, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});
const departments = [
  { value: 'administracion', label: 'Administración' },
  { value: 'auditoria', label: 'Auditoría' },
  { value: 'finanzas', label: 'Finanzas' },
  { value: 'legal', label: 'Legal' },
  { value: 'operaciones', label: 'Operaciones' },
  { value: 'recursos humanos', label: 'Recursos Humanos' },
  { value: 'tecnologia', label: 'Tecnología' },
];
template.addGlobal('isDefaultDepartment', (value: string) => departments.some((department) => department.value === value));
const accountNotices = {
  revoke: 'Acceso revocado y sesiones de SecureDocs cerradas.',
  reactivate: 'Acceso reactivado.',
  delete: 'Usuario eliminado de la lista de cuentas.',
};
const paths: Record<string, string> = {
  index: '/', logout: '/logout', login: '/login', users: '/users', audit_page: '/audit',
  upload: '/documents', detail: '/documents/:doc_id', download: '/documents/:doc_id/download',
  verify: '/documents/:doc_id/verify', sign: '/documents/:doc_id/sign', grant: '/documents/:doc_id/grant',
  revoke: '/documents/:doc_id/grants/:user_id/revoke', update_user: '/users/:user_id',
  delete_document: '/documents/:doc_id/delete',
  change_user_access: '/users/:user_id/access/:account_action',
};
template.addGlobal('url_for', (key: string, params: Record<string, string> = {}) => {
  if (key === 'static') return '/static/' + encodeURIComponent(params.filename);
  const path = paths[key].replace(/:(\w+)/g, (_, parameter) => encodeURIComponent(params[parameter]));
  return params.before ? path + '?before=' + encodeURIComponent(params.before) : path;
});

export function render(req: WebRequest, res: Response, page: string, status = 200, context = {}) {
  res.status(status).send(template.render('app.html', {
    ...context, page, g: { user: req.actor }, csrf: req.securedocs?.csrf, roles, classes, departments,
  }));
}

function field(req: WebRequest, key: string): string {
  const value = req.body?.[key];
  return typeof value === 'string' ? value : '';
}

function departmentField(req: WebRequest): string {
  const value = field(req, 'department');
  return (value === '__custom__' ? field(req, 'customDepartment') : value).trim().toLowerCase();
}

function username(req: WebRequest) {
  return field(req, 'username').trim().toLowerCase().slice(0, 40);
}

@Controller()
export class WebController {
  constructor(private readonly accounts: Accounts, private readonly docs: Documents,
    private readonly db: Database, private readonly keycloak: Keycloak) {}

  @Get('/')
  async index(@Req() req: WebRequest, @Res() res: Response) {
    if (!req.actor) return res.redirect('/login');
    const documents = await this.docs.list(req.actor);
    const notice = req.query.notice === 'upload' ? 'Selecciona un TXT UTF-8 válido de hasta 5 MiB.'
      : req.query.notice === 'deleted' ? 'Documento eliminado.' : undefined;
    render(req, res, 'documents', 200, {
      documents, notice, hasOwned: documents.some((doc) => doc.owner === req.actor?.id),
    });
  }

  @Get('/login')
  loginPage(@Req() req: WebRequest, @Res() res: Response) {
    if (req.actor) return res.redirect('/');
    if (this.keycloak.enabled) return this.oidcStart(req, res);
    render(req, res, 'login');
  }

  @Get('/healthz')
  health() {
    return 'ok';
  }

  @Get('/oidc/start')
  oidcStart(@Req() req: WebRequest, @Res() res: Response) {
    if (!this.keycloak.enabled || req.actor) return res.redirect('/');
    const { challenge, url } = this.keycloak.begin();
    writeSession(res, { ...fresh(), oidc: challenge });
    return res.redirect(url);
  }

  @Get('/oidc/callback')
  async oidcCallback(@Req() req: WebRequest, @Res() res: Response) {
    const challenge = req.securedocs.oidc;
    writeSession(res, fresh());
    const { code, state } = req.query;
    if (!this.keycloak.enabled || !challenge || typeof code !== 'string' || typeof state !== 'string') {
      return res.redirect('/login');
    }
    try {
      const subject = await this.keycloak.authenticate(challenge, code, state);
      const token = await this.accounts.completeOidc(subject);
      writeSession(res, { ...fresh(), token });
      return res.redirect('/');
    } catch {
      await audit(this.db.pool, 'anónimo', 'inicio_sesion', 'Keycloak', 'denegado');
      return render(req, res, 'message', 401, {
        message: 'La autenticación falló o la identidad no está vinculada.',
        backToLogin: true,
      });
    }
  }

  @Post('/login')
  async login(@Req() req: WebRequest, @Res() res: Response) {
    if (this.keycloak.enabled) return res.redirect('/login');
    await this.csrf(req);
    if (req.actor) return res.redirect('/');
    const result = await this.accounts.credentials(username(req), field(req, 'password'));
    req.securedocs = fresh();
    if (result.user) {
      req.securedocs.pending = { id: result.user.id, expires: Date.now() + 180000 };
      writeSession(res, req.securedocs);
      return res.redirect('/mfa');
    }
    writeSession(res, req.securedocs);
    render(req, res, 'login', result.blocked ? 429 : 401, {
      notice: result.blocked ? 'Demasiados intentos. Vuelve en cinco minutos.' : 'Credenciales incorrectas.',
    });
  }

  @Get('/mfa')
  mfaPage(@Req() req: WebRequest, @Res() res: Response) {
    if (this.keycloak.enabled) return res.redirect('/login');
    if (!req.securedocs.pending || req.securedocs.pending.expires <= Date.now()) return res.redirect('/login');
    render(req, res, 'mfa');
  }

  @Post('/mfa')
  async mfa(@Req() req: WebRequest, @Res() res: Response) {
    if (this.keycloak.enabled) return res.redirect('/login');
    await this.csrf(req);
    const pending = req.securedocs.pending;
    if (!pending || pending.expires < Date.now()) return res.redirect('/login');
    const result = await this.accounts.confirm(pending.id, field(req, 'code'));
    if (result.token) {
      writeSession(res, { ...fresh(), token: result.token });
      return res.redirect('/');
    }
    render(req, res, 'mfa', result.blocked ? 429 : 401, {
      notice: result.blocked ? 'Demasiados intentos. Vuelve en cinco minutos.' : 'Código TOTP inválido o ya utilizado.',
    });
  }

  @Post('/logout')
  async logout(@Req() req: WebRequest, @Res() res: Response) {
    await this.csrf(req);
    if (req.actor && req.securedocs.token) await this.accounts.logout(req.securedocs.token, req.actor);
    writeSession(res, fresh());
    return res.redirect(this.keycloak.enabled ? this.keycloak.logoutUrl() : '/login');
  }

  @Post('/documents')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: MAX_FILE + 1, files: 1, fields: 2, fieldSize: 256 } }))
  async upload(@Req() req: WebRequest, @Res() res: Response, @UploadedFile() file?: Express.Multer.File) {
    await this.csrf(req);
    const actor = await this.role(req, 'empleado', 'cargar', 'documentos');
    try {
      const upload = file && { filename: file.originalname, content: file.buffer };
      const id = await this.docs.create(actor, upload, field(req, 'classification'));
      return res.redirect(`/documents/${id}`);
    } catch (error) {
      if (!(error instanceof InvalidInput)) throw error;
      return res.redirect('/?notice=upload');
    }
  }

  @Get('/documents/:id')
  async detail(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    const detail = await this.docs.detail(req.actor, id);
    render(req, res, 'detail', 200, {
      ...detail, confirmDelete: req.query.delete === '1' && req.actor?.id === detail.doc.owner,
    });
  }

  @Post('/documents/:id/delete')
  async deleteDocument(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    await this.csrf(req);
    await this.docs.delete(req.actor, id);
    return res.redirect('/?notice=deleted');
  }

  @Get('/documents/:id/download')
  async download(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    const file = await this.docs.download(req.actor, id);
    res.attachment(file.filename).type('text/plain').send(file.content);
  }

  @Post('/documents/:id/grant')
  async share(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    await this.csrf(req);
    await this.docs.share(req.actor, id, username(req));
    return res.redirect(`/documents/${id}`);
  }

  @Post('/documents/:id/grants/:user/revoke')
  async revoke(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string, @Param('user') user: string) {
    await this.csrf(req);
    await this.docs.revoke(req.actor, id, this.integer(user));
    return res.redirect(`/documents/${id}`);
  }

  @Post('/documents/:id/sign')
  async sign(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    await this.csrf(req);
    const actor = await this.role(req, 'gerente', 'firmar', id);
    await this.docs.sign(actor, id);
    return res.redirect(`/documents/${id}`);
  }

  @Post('/documents/:id/verify')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: MAX_FILE + 1, files: 1, fields: 1, fieldSize: 256 } }))
  async verify(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string,
    @UploadedFile() file?: Express.Multer.File) {
    await this.csrf(req);
    const copy = req.is('multipart/form-data') ? {
      file: file && { filename: file.originalname, content: file.buffer },
    } : undefined;
    const result = await this.docs.verify(req.actor, id, copy);
    const status = result.valid ? 200 : 409;
    if (req.headers.accept === 'application/json') return res.status(status).json(result);
    render(req, res, 'message', status, { message: result.message });
  }

  @Get('/users')
  async users(@Req() req: WebRequest, @Res() res: Response) {
    const actor = await this.role(req, 'administrador', 'administrar_usuarios', 'usuarios');
    const users = await this.accounts.list();
    const selected = (param: unknown) => users.find((user) => String(user.id) === param && user.id !== actor.id)?.id;
    const result = req.query.result;
    const notice = result === 'revoke' || result === 'reactivate' || result === 'delete' ? accountNotices[result]
      : result === 'updated' ? 'Cambios guardados.' : undefined;
    render(req, res, 'users', 200, {
      users, editingId: selected(req.query.edit), confirmDeleteId: selected(req.query.delete), notice,
      keycloakConsole: this.keycloak.enabled,
    });
  }

  @Post('/users')
  async createUser(@Req() req: WebRequest, @Res() res: Response) {
    await this.csrf(req);
    const actor = await this.role(req, 'administrador', 'administrar_usuarios', 'usuarios');
    const name = username(req);
    const secret = await this.accounts.create(name, field(req, 'password'), field(req, 'role'),
      departmentField(req), actor,
      this.keycloak.enabled ? (username, password) => this.keycloak.provision(username, password) : undefined);
    if (this.keycloak.enabled) {
      render(req, res, 'users', 200, {
        users: await this.accounts.list(), notice: 'Cuenta creada. Keycloak mostrará su QR en el primer acceso.',
        keycloakConsole: true,
      });
      return;
    }
    const svg = await QRCode.toString(makeTotp(name, secret).toString(), { type: 'svg' });
    render(req, res, 'users', 200, {
      users: await this.accounts.list(), username: name, otp: secret.base32, qr: Buffer.from(svg).toString('base64'),
    });
  }

  @Post('/users/:id')
  async update(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string) {
    await this.csrf(req);
    const actor = await this.role(req, 'administrador', 'administrar_usuarios', id);
    await this.accounts.update(actor, this.integer(id), field(req, 'role'), departmentField(req));
    return res.redirect('/users?result=updated');
  }

  @Post('/users/:id/access/:action')
  async changeAccess(@Req() req: WebRequest, @Res() res: Response, @Param('id') id: string,
    @Param('action') action: string) {
    await this.csrf(req);
    const actor = await this.role(req, 'administrador', 'administrar_usuarios', id);
    if (action !== 'revoke' && action !== 'reactivate' && action !== 'delete') {
      throw new InvalidInput('Acción de cuenta inválida.');
    }
    await this.accounts.changeAccess(actor, this.integer(id), action);
    return res.redirect('/users?result=' + action);
  }

  @Get('/audit')
  async audit(@Req() req: WebRequest, @Res() res: Response) {
    await this.role(req, 'administrador', 'consultar_auditoria', 'auditoría');
    const before = typeof req.query.before === 'string' ? this.integer(req.query.before) : undefined;
    const entries = await this.accounts.auditLog(before);
    render(req, res, 'audit', 200, {
      entries: entries.slice(0, 100).map((entry) => ({
        ...entry, timestamp: entry.time.toISOString(), dateLabel: auditDate.format(entry.time),
        timeLabel: auditTime.format(entry.time),
      })),
      more: entries.length > 100, previous: entries[99]?.id,
    });
  }

  private integer(value: string) {
    if (!/^\d{1,10}$/.test(value) || Number(value) > 2147483647) throw new InvalidInput('Identificador inválido.');
    return Number(value);
  }

  private async csrf(req: WebRequest) {
    if (!equal(req.securedocs.csrf, field(req, 'csrf'))) {
      await audit(this.db.pool, req.actor?.username ?? 'anónimo', 'csrf', req.path, 'denegado');
      throw new ForbiddenException();
    }
  }

  private async role(req: WebRequest, expected: Role, action: string, resource: string): Promise<Actor> {
    if (req.actor?.role !== expected) {
      await audit(this.db.pool, req.actor?.username ?? 'anónimo', action, resource, 'denegado');
      throw new ForbiddenException();
    }
    return req.actor;
  }
}
