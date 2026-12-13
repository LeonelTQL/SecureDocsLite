import { Injectable } from '@nestjs/common';
import { createHash, randomBytes } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { equal } from './crypto';

const client = 'securedocs-web';
const realm = '/realms/securedocs/protocol/openid-connect';
export type Challenge = { state: string; nonce: string; verifier: string; expires: number };

@Injectable()
export class Keycloak {
  readonly internal = process.env.KEYCLOAK_INTERNAL;
  readonly publicUrl = process.env.PUBLIC_URL;
  readonly enabled = Boolean(this.internal);
  private readonly jwks = this.internal && createRemoteJWKSet(new URL(this.internal + realm + '/certs'));

  begin() {
    const random = () => randomBytes(32).toString('base64url');
    const challenge = { state: random(), nonce: random(), verifier: random(), expires: Date.now() + 15 * 60000 };
    const query = new URLSearchParams({
      client_id: client, redirect_uri: this.publicUrl + '/oidc/callback', response_type: 'code',
      scope: 'openid', state: challenge.state, nonce: challenge.nonce, prompt: 'login',
      code_challenge: createHash('sha256').update(challenge.verifier).digest('base64url'), code_challenge_method: 'S256',
    });
    return { challenge, url: `${this.publicUrl}/idp${realm}/auth?${query}` };
  }

  async authenticate(challenge: Challenge, code: string, state: string): Promise<string> {
    if (!this.jwks || !code || !equal(challenge.state, state) || challenge.expires <= Date.now()) {
      throw new Error('Solicitud OIDC inválida.');
    }
    const tokens = await this.token({
      grant_type: 'authorization_code', client_id: client, client_secret: process.env.SECUREDOCS_OIDC_SECRET!,
      code, redirect_uri: this.publicUrl + '/oidc/callback', code_verifier: challenge.verifier,
    });
    if (typeof tokens.id_token !== 'string') throw new Error('Keycloak no devolvió un ID token.');
    const { payload } = await jwtVerify(tokens.id_token, this.jwks, {
      issuer: this.publicUrl + '/idp/realms/securedocs', audience: client, algorithms: ['RS256'],
      requiredClaims: ['sub', 'nonce', 'exp', 'iat'],
    });
    if (payload.nonce !== challenge.nonce || !payload.sub ||
        (payload.azp !== undefined && payload.azp !== client)) throw new Error('Identidad OIDC inválida.');
    return payload.sub;
  }

  logoutUrl() {
    const query = new URLSearchParams({ client_id: client, post_logout_redirect_uri: this.publicUrl + '/login?signedout=1' });
    return `${this.publicUrl}/idp${realm}/logout?${query}`;
  }

  async provision(username: string, password: string): Promise<string> {
    const tokens = await this.token({
      grant_type: 'client_credentials', client_id: 'securedocs-provisioner',
      client_secret: process.env.SECUREDOCS_PROVISION_SECRET!,
    });
    if (!tokens.access_token) throw new Error('Keycloak no devolvió un token de aprovisionamiento.');
    const response = await fetch(this.internal + '/admin/realms/securedocs/users', {
      method: 'POST', signal: AbortSignal.timeout(8000),
      headers: { Authorization: 'Bearer ' + tokens.access_token, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username, enabled: true, firstName: username, lastName: 'SecureDocs', email: `${username}@securedocs.invalid`,
        requiredActions: ['CONFIGURE_TOTP'], credentials: [{ type: 'password', value: password, temporary: false }],
      }),
    });
    const location = response.headers.get('location');
    const id = location && location.split('/').pop();
    if (response.status !== 201 || !id || !/^[a-f0-9-]{36}$/i.test(id)) {
      throw new Error(`Keycloak rechazó el aprovisionamiento (HTTP ${response.status}).`);
    }
    return id;
  }

  private async token(fields: Record<string, string>): Promise<{ access_token?: string; id_token?: string }> {
    const response = await fetch(this.internal + realm + '/token', {
      method: 'POST', body: new URLSearchParams(fields), signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) throw new Error(`Keycloak rechazó la solicitud (HTTP ${response.status}).`);
    return response.json() as Promise<{ access_token?: string; id_token?: string }>;
  }
}
