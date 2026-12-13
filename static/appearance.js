(() => {
  const key = 'securedocs-theme';
  const root = document.documentElement;
  const prefersDark = matchMedia('(prefers-color-scheme: dark)');
  let preference;
  try { preference = localStorage.getItem(key); } catch { /* Storage can be disabled. */ }
  const explicit = () => preference === 'light' || preference === 'dark';
  const theme = () => explicit() ? preference : prefersDark.matches ? 'dark' : 'light';
  const buttons = [];
  const apply = () => {
    root.dataset.theme = theme();
    buttons.forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.mode === root.dataset.theme)));
  };
  apply();
  prefersDark.addEventListener('change', apply);
  window.addEventListener('storage', (event) => {
    if (event.key === key) {
      preference = event.newValue;
      apply();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    let slot = document.querySelector('[data-theme-slot]');
    const keycloakHeader = document.querySelector('.pf-v5-c-login__main-header');
    if (!slot && keycloakHeader) {
      slot = document.createElement('div');
      slot.className = 'keycloak-theme-slot';
      keycloakHeader.prepend(slot);
    }
    if (slot) {
      const control = document.createElement('div');
      control.className = 'theme-toggle';
      control.setAttribute('role', 'group');
      control.setAttribute('aria-label', 'Apariencia');
      [['light', 'Claro'], ['dark', 'Oscuro']].forEach(([mode, label]) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.dataset.mode = mode;
        button.textContent = label;
        button.addEventListener('click', () => {
          preference = mode;
          try { localStorage.setItem(key, mode); } catch { /* Apply for this page. */ }
          apply();
        });
        buttons.push(button);
        control.append(button);
      });
      slot.append(control);
      apply();
    }

    document.querySelectorAll('[data-department-picker]').forEach((picker) => {
      const select = picker.querySelector('[data-department-select]');
      const option = picker.querySelector('[data-custom-department]');
      const custom = picker.querySelector('[data-department-custom]');
      const input = custom.querySelector('input');
      option.disabled = false;
      const refresh = (focus = false) => {
        const enabled = select.value === option.value;
        custom.hidden = !enabled;
        input.disabled = !enabled;
        input.required = enabled;
        if (enabled && focus) input.focus();
      };
      select.addEventListener('change', () => refresh(true));
      refresh();
    });

    document.querySelectorAll('[data-file-picker]').forEach((picker) => {
      const file = picker.querySelector('[data-upload-file]');
      const zone = picker.querySelector('[data-upload-zone]');
      const name = picker.querySelector('[data-upload-name]');
      const clear = picker.querySelector('[data-upload-clear]');
      const placeholder = name.textContent;
      const refresh = () => {
        const selected = file.files[0];
        name.textContent = selected?.name ?? placeholder;
        zone.classList.toggle('has-file', Boolean(selected));
        clear.hidden = !selected;
      };
      file.addEventListener('change', refresh);
      clear.addEventListener('click', () => {
        file.value = '';
        refresh();
        file.focus();
      });
      refresh();
    });

    const verification = document.querySelector('[data-verification-form]');
    const modal = document.querySelector('[data-verification-modal]');
    if (verification && typeof modal?.showModal === 'function') {
      const copy = modal.querySelector('[data-verification-copy]');
      const copyFile = copy.querySelector('input[type=file]');
      const compare = copy.querySelector('button[type=submit]');
      const source = modal.querySelector('[data-verification-source]');
      const message = modal.querySelector('[data-verification-message]');
      const checks = modal.querySelector('[data-verification-checks]');
      const hash = modal.querySelector('[data-verification-hash]');
      const signature = modal.querySelector('[data-verification-signature]');
      const trigger = verification.querySelector('button');
      modal.addEventListener('close', () => trigger.focus());
      async function verify(event) {
        event.preventDefault();
        if (trigger.getAttribute('aria-disabled') === 'true') return;
        const form = event.currentTarget;
        const fromCopy = form === copy;
        const fields = new FormData(form);
        source.textContent = fromCopy ? `Copia: ${copyFile.files[0].name}` : 'Documento guardado';
        trigger.setAttribute('aria-disabled', 'true');
        compare.disabled = true;
        modal.dataset.result = 'pending';
        message.textContent = 'Verificando…';
        checks.hidden = true;
        if (!modal.open) modal.showModal();
        try {
          const response = await fetch(form.action, {
            method: 'POST', headers: { Accept: 'application/json' },
            body: fromCopy ? fields : new URLSearchParams(fields),
          });
          const result = await response.json();
          if (typeof result.valid === 'boolean') {
            modal.dataset.result = result.valid ? 'valid' : 'invalid';
            message.textContent = fromCopy
              ? (result.valid ? 'La copia coincide con el original.' : 'La copia no pasó la verificación.')
              : (result.valid ? 'Verificación completada.' : 'El documento no pasó la verificación.');
            hash.textContent = result.hashOk ? 'Coincide' : 'No coincide';
            hash.dataset.check = result.hashOk ? 'ok' : 'error';
            signature.textContent = result.signatureOk === null ? 'Sin firma' : result.signatureOk ? 'Válida' : 'Inválida';
            signature.dataset.check = result.signatureOk === null ? 'neutral' : result.signatureOk ? 'ok' : 'error';
            checks.hidden = false;
          } else {
            modal.dataset.result = 'invalid';
            message.textContent = result.message;
          }
        } catch {
          modal.dataset.result = 'invalid';
          message.textContent = 'No se pudo verificar el documento. Inténtalo de nuevo.';
        } finally {
          trigger.removeAttribute('aria-disabled');
          compare.disabled = false;
        }
      }
      verification.addEventListener('submit', verify);
      copy.addEventListener('submit', verify);
    }

    const input = document.querySelector('[data-file-search]');
    if (!input) return;
    const normalize = (value) => value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
    const rows = [...document.querySelectorAll('[data-file-row]')];
    const empty = document.querySelector('[data-search-empty]');
    const count = document.querySelector('[data-visible-count]');
    document.querySelector('[data-search-area]').hidden = false;
    input.addEventListener('input', () => {
      const query = normalize(input.value.trim());
      let visible = 0;
      rows.forEach((row) => {
        row.hidden = !normalize(row.dataset.fileRow).includes(query);
        if (!row.hidden) visible++;
      });
      empty.hidden = visible > 0;
      count.textContent = visible;
    });
  });
})();
