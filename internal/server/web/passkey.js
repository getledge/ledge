// Ledge WebAuthn passkey helper (strict CSP, served from 'self').
(function () {
  'use strict';
  if (!window.PublicKeyCredential || !navigator.credentials) {
    document.querySelectorAll('[data-passkey-msg]').forEach(function (el) {
      el.textContent = 'This browser does not support passkeys.';
    });
    return;
  }

  function unb64u(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function b64u(buf) {
    var b = new Uint8Array(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function decode(pk) {
    pk.challenge = unb64u(pk.challenge);
    if (pk.user) pk.user.id = unb64u(pk.user.id);
    (pk.excludeCredentials || []).forEach(function (c) { c.id = unb64u(c.id); });
    (pk.allowCredentials || []).forEach(function (c) { c.id = unb64u(c.id); });
    return pk;
  }

  function encode(cred) {
    var r = cred.response;
    var out = {
      id: cred.id,
      rawId: b64u(cred.rawId),
      type: cred.type,
      response: { clientDataJSON: b64u(r.clientDataJSON) },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
    if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
    if (r.attestationObject) {
      out.response.attestationObject = b64u(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    } else {
      out.response.authenticatorData = b64u(r.authenticatorData);
      out.response.signature = b64u(r.signature);
      if (r.userHandle) out.response.userHandle = b64u(r.userHandle);
    }
    return JSON.stringify(out);
  }

  function post(url, data) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      body: new URLSearchParams(data)
    }).then(function (res) {
      return res.json().catch(function () {
        return { error: 'Something went wrong. Try again.' };
      }).then(function (j) {
        if (res.status === 401 && j && typeof j.redirect === 'string' && j.redirect.charAt(0) === '/' && j.redirect.charAt(1) !== '/') {
          window.location.replace(j.redirect);
          return new Promise(function () {});
        }
        if (!res.ok) throw new Error((j && typeof j.error === 'string' && j.error) || 'Something went wrong. Try again.');
        return j;
      });
    });
  }

  function say(msg) {
    var el = document.querySelector('[data-passkey-msg]');
    if (el) el.textContent = msg;
  }

  function friendly(err) {
    if (err && err.name === 'NotAllowedError') return 'Cancelled, or no Ledge passkey on this device.';
    if (err && err.name === 'InvalidStateError') return 'This device already has a Ledge passkey for your account.';
    return (err && err.message) || 'Passkey verification failed. Try again.';
  }

  document.querySelectorAll('[data-passkey-login]').forEach(function (btn) {
    btn.disabled = false;
    btn.addEventListener('click', function () {
      var csrf = btn.getAttribute('data-csrf');
      btn.disabled = true;
      say('');
      post('/login/passkey/begin', { csrf: csrf })
        .then(function (o) {
          return navigator.credentials.get({ publicKey: decode(o.publicKey) });
        })
        .then(function (cred) {
          return post('/login/passkey/finish', { csrf: csrf, credential: encode(cred) });
        })
        .then(function (j) {
          window.location = j.next || '/investigate';
        })
        .catch(function (err) {
          btn.disabled = false;
          say(friendly(err));
        });
    });
  });

  document.querySelectorAll('[data-passkey-register]').forEach(function (btn) {
    btn.disabled = false;
    btn.addEventListener('click', function () {
      var csrf = btn.getAttribute('data-csrf');
      var nameEl = document.querySelector('[data-passkey-name]');
      var name = nameEl ? nameEl.value : '';
      btn.disabled = true;
      say('');
      post('/passkeys/begin', { csrf: csrf })
        .then(function (o) {
          return navigator.credentials.create({ publicKey: decode(o.publicKey) });
        })
        .then(function (cred) {
          return post('/passkeys/finish', { csrf: csrf, name: name, credential: encode(cred) });
        })
        .then(function (j) {
          window.location = j.next || '/security';
        })
        .catch(function (err) {
          btn.disabled = false;
          say(friendly(err));
        });
    });
  });
})();
