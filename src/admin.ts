import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { readFileSync } from 'node:fs';
import { Accounts } from './application/accounts';
import { AppModule } from './module';
import { Database } from './infrastructure/database';
import { Keycloak } from './infrastructure/keycloak';

async function create() {
  const username = process.argv[2]?.trim().toLowerCase();
  if (!username) throw new Error('Uso: node dist/admin.js USUARIO con la contraseña en stdin.');
  const password = readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  const app = await NestFactory.createApplicationContext(AppModule, { logger: false });
  try {
    await app.get(Database).migrate();
    const accounts = app.get(Accounts);
    const keycloak = app.get(Keycloak);
    if (process.argv[3] === '--link') {
      if (!keycloak.enabled) throw new Error('Arranca SecureDocs con Keycloak antes de vincular cuentas.');
      await accounts.linkOidc(username, password, () => keycloak.provision(username, password));
      console.log(`Identidad Keycloak vinculada a ${username}.`);
    } else {
      const secret = await accounts.create(username, password, 'administrador', 'administracion', undefined,
        keycloak.enabled ? (name, value) => keycloak.provision(name, value) : undefined);
      console.log(keycloak.enabled ? `Keycloak mostrará el QR de ${username} en su primer acceso.`
        : `Clave TOTP para ${username}: ${secret.base32}`);
    }
  } finally {
    await app.close();
  }
}

void create().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
