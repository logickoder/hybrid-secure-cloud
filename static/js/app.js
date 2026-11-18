'use strict';

document.addEventListener('DOMContentLoaded', () => {
  for (const btn of document.querySelectorAll('[data-dismiss]')) {
    btn.addEventListener('click', () => btn.closest('.toast').remove());
  }
  for (const toast of document.querySelectorAll('.toast-success, .toast-info')) {
    setTimeout(() => toast.remove(), 6000);
  }

  for (const form of document.querySelectorAll('form[data-confirm]')) {
    form.addEventListener('submit', (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  }

  const form = document.getElementById('upload-form');
  const input = document.getElementById('file-input');
  const transfer = document.querySelector('[data-transfer]');
  if (form && input) {
    const maxBytes = Number(input.dataset.maxBytes);
    let sending = false;

    const toast = (text) => {
      let stack = document.querySelector('.toasts');
      if (!stack) {
        stack = document.createElement('div');
        stack.className = 'toasts';
        stack.setAttribute('aria-live', 'polite');
        document.body.append(stack);
      }
      const item = document.createElement('div');
      item.className = 'toast toast-error';
      item.setAttribute('role', 'alert');
      const message = document.createElement('p');
      message.textContent = text;
      const close = document.createElement('button');
      close.className = 'icon-btn toast-close';
      close.type = 'button';
      close.setAttribute('aria-label', 'Dismiss');
      close.innerHTML = '<svg class="icon"><use href="#i-close"/></svg>';
      close.addEventListener('click', () => item.remove());
      const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      icon.setAttribute('class', 'icon toast-icon');
      icon.innerHTML = '<use href="#i-alert"/>';
      item.append(icon, message, close);
      stack.append(item);
    };

    const send = () => {
      const file = input.files[0];
      if (!file || sending) return;
      if (maxBytes && file.size > maxBytes) {
        toast(`${file.name} is too large. Files are limited to ${input.dataset.limitMb} MB. Choose a smaller file.`);
        input.value = '';
        return;
      }
      sending = true;
      document.querySelector('.toasts')?.remove();
      for (const btn of document.querySelectorAll('[data-pick]')) btn.disabled = true;
      if (transfer) {
        transfer.querySelector('[data-transfer-name]').textContent = file.name;
        transfer.hidden = false;
      }
      form.submit();
    };
    input.addEventListener('change', send);
    for (const btn of document.querySelectorAll('[data-pick]')) {
      btn.addEventListener('click', () => input.click());
    }

    // Stop a drop that misses the panel from opening the file in the tab.
    document.addEventListener('dragover', (event) => event.preventDefault());
    document.addEventListener('drop', (event) => event.preventDefault());

    const zone = document.querySelector('[data-dropzone]');
    if (zone) {
      let depth = 0;
      zone.addEventListener('dragenter', (event) => {
        event.preventDefault();
        depth += 1;
        zone.classList.add('dragging');
      });
      zone.addEventListener('dragleave', () => {
        depth -= 1;
        if (depth <= 0) zone.classList.remove('dragging');
      });
      zone.addEventListener('drop', (event) => {
        depth = 0;
        zone.classList.remove('dragging');
        const files = event.dataTransfer?.files;
        if (!files?.length) return;
        const picked = new DataTransfer();
        picked.items.add(files[0]);
        input.files = picked.files;
        send();
      });
    }
  }

  const search = document.querySelector('[data-search]');
  const noMatch = document.querySelector('[data-no-match]');
  const rows = document.querySelectorAll('tr[data-name]');
  search?.addEventListener('input', () => {
    const query = search.value.trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      const match = row.dataset.name.includes(query);
      row.hidden = !match;
      if (match) shown += 1;
    }
    if (noMatch) noMatch.hidden = shown > 0;
  });

  const shell = document.querySelector('.shell');
  const menuBtn = document.querySelector('[data-open-sidebar]');
  const closeNav = () => {
    if (!shell?.classList.contains('nav-open')) return;
    shell.classList.remove('nav-open');
    menuBtn?.focus();
  };
  menuBtn?.addEventListener('click', () => {
    shell?.classList.add('nav-open');
    document.querySelector('#sidebar a, #sidebar button')?.focus();
  });
  document.querySelector('[data-close-sidebar]')?.addEventListener('click', closeNav);

  const account = document.querySelector('details.account');
  document.addEventListener('click', (event) => {
    if (account?.open && !account.contains(event.target)) account.open = false;
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (account?.open) account.open = false;
    closeNav();
  });
});
