const { randomBytes } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { mkdirSync, readFileSync, writeFileSync, existsSync } = require('node:fs');
const { join } = require('node:path');

const username = 'keycloak-admin';

async function configureRealm() {
  const { KEYCLOAK_INTERNAL, SECUREDOCS_RECOVERY_USER, SECUREDOCS_RECOVERY_PASSWORD } = process.env;
  const token = await fetch(KEYCLOAK_INTERNAL + '/realms/master/protocol/openid-connect/token', {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: SECUREDOCS_RECOVERY_USER,
      password: SECUREDOCS_RECOVERY_PASSWORD,
    }),
  });
  if (!token.ok) throw new Error('Inicio de sesión de recuperación: HTTP ' + token.status);
  const { access_token } = await token.json();

  async function api(path, method = 'GET', body) {
    const response = await fetch(KEYCLOAK_INTERNAL + '/admin/realms/' + path, {
      method,
      headers: { authorization: 'Bearer ' + access_token, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(method + ' ' + path + ': HTTP ' + response.status);
    return response;
  }

  const findUser = async (realm, name) =>
    (await (await api(realm + '/users?' + new URLSearchParams({ username: name, exact: 'true' }))).json())[0];
  const temporary = await findUser('master', SECUREDOCS_RECOVERY_USER);
  if (!temporary) throw new Error('No se encontró la cuenta temporal de recuperación.');
  try {
    if (await findUser('securedocs', username)) {
      throw new Error('La cuenta ' + username + ' ya existe. Se conservó su contraseña.');
    }
    const [management] = await (await api('securedocs/clients?clientId=realm-management')).json();
    if (!management) throw new Error('No se encontró el cliente realm-management.');
    const clientPath = 'securedocs/clients/' + management.id;
    const role = await (await api(clientPath + '/roles/realm-admin')).json();
    const result = await api('securedocs/users', 'POST', {
      username,
      firstName: 'Administrador',
      lastName: 'Keycloak',
      email: 'keycloak-admin@securedocs.invalid',
      enabled: true,
      requiredActions: ['CONFIGURE_TOTP'],
      credentials: [{ type: 'password', value: process.env.SECUREDOCS_CONSOLE_PASSWORD, temporary: false }],
    });
    const userPath = 'securedocs/users/' + new URL(result.headers.get('location')).pathname.split('/').pop();
    const mappings = userPath + '/role-mappings/clients/' + management.id;
    try {
      await api(mappings, 'POST', [role]);
      const roles = await (await api(mappings)).json();
      if (!roles.some(({ name }) => name === 'realm-admin')) throw new Error('No se confirmó el rol realm-admin.');
      console.log('Cuenta de consola creada con el rol realm-admin.');
    } catch (error) {
      await api(userPath, 'DELETE');
      throw error;
    }
  } finally {
    await api('master/users/' + temporary.id, 'DELETE');
  }
}

function provision() {
  const root = join(__dirname, '..');
  const directory = join(root, 'instance');
  const credentials = join(directory, 'acceso-keycloak.txt');
  if (existsSync(credentials)) throw new Error('Ya existe instance/acceso-keycloak.txt.');

  const secrets = {
    SECUREDOCS_RECOVERY_USER: 'securedocs-setup-' + randomBytes(6).toString('hex'),
    SECUREDOCS_RECOVERY_PASSWORD: randomBytes(32).toString('hex'),
    SECUREDOCS_CONSOLE_PASSWORD: randomBytes(32).toString('hex'),
  };
  const recovery = ['-e', 'SECUREDOCS_RECOVERY_USER', '-e', 'SECUREDOCS_RECOVERY_PASSWORD'];
  const env = { ...process.env, ...secrets };
  const compose = ['compose', '-f', 'compose.yaml', '-f', 'compose.keycloak.yaml'];
  function docker(args, input, capture = false) {
    const result = spawnSync('docker', [...compose, ...args], {
      cwd: root, env, input, encoding: 'utf8',
      stdio: [input ? 'pipe' : 'ignore', capture ? 'pipe' : 'inherit', 'inherit'],
    });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error('Falló docker compose ' + args[0] + ' (código ' + result.status + ').');
    return result.stdout;
  }

  docker(['up', '--build', '--wait', '--wait-timeout', '300']);
  const publicUrl = docker(['exec', '-T', 'securedocs', 'printenv', 'PUBLIC_URL'], undefined, true).trim();
  const consoleUrl = new URL('/idp/admin/securedocs/console/', publicUrl).href;
  mkdirSync(directory, { recursive: true });
  docker(['stop', 'keycloak']);
  try {
    docker(['run', '--rm', '--no-deps', '-T', ...recovery, 'keycloak', 'bootstrap-admin', 'user',
      '--username:env', 'SECUREDOCS_RECOVERY_USER', '--password:env', 'SECUREDOCS_RECOVERY_PASSWORD', '--no-prompt']);
  } finally {
    docker(['up', '--wait', '--wait-timeout', '300']);
  }

  // Save the generated password before the API call so it remains available if cleanup fails.
  writeFileSync(credentials, `Consola: ${consoleUrl}\nUsuario: ${username}\nContraseña: ${secrets.SECUREDOCS_CONSOLE_PASSWORD}\n`,
    { flag: 'wx', mode: 0o600 });
  docker(['exec', '-T', ...recovery, '-e', 'SECUREDOCS_CONSOLE_PASSWORD', 'securedocs',
    'node', '-', '--configure-realm'], readFileSync(__filename, 'utf8'));
  console.log('Credenciales locales guardadas en instance/acceso-keycloak.txt.');
}

Promise.resolve().then(() => {
  if (process.argv.includes('--configure-realm')) return configureRealm();
  provision();
}).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
