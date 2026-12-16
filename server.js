const http = require('http');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = Number(process.env.PORT || 10000);
const sessions = new Map(); // token -> { hostWs, hostSecret, friendWs, expiresAt, supaUrl, supaKey, consumed }

function safeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function isValidSession(session) {
  return Boolean(session && !session.consumed && Date.now() < session.expiresAt);
}

async function verifyTokenRemote(session, token) {
  if (!session.supaUrl || !session.supaKey) return isValidSession(session);
  try {
    const res = await fetch(`${session.supaUrl}/rest/v1/rpc/check_invite_token`, {
      method: 'POST',
      headers: {
        apikey: session.supaKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ p_token: token }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    return Boolean(data && data.valid === true);
  } catch {
    return isValidSession(session);
  }
}

function buildInviteHtml({ token, supaUrl, supaKey, isValid }) {
  if (!isValid) {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vistaro</title>
<style>
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:#FAFAFA; color:#111111; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; box-sizing:border-box; }
  .card { background:#FFFFFF; border:1px solid #E0E0E0; border-radius:10px; max-width:440px; width:100%; padding:28px; box-sizing:border-box; }
  .brand { display:flex; align-items:center; gap:10px; font-size:20px; font-weight:600; margin-bottom:14px; }
  .logo { width:32px; height:32px; border-radius:7px; background:#2F6F4E; color:#FFFFFF; display:flex; align-items:center; justify-content:center; font-weight:700; }
  p { margin:0; font-size:14px; color:#5A5A5A; line-height:1.5; }
</style>
</head>
<body>
  <div class="card">
    <div class="brand"><div class="logo">V</div><span>Vistaro</span></div>
    <p>This Vistaro invite link is invalid, offline, or has expired.</p>
  </div>
</body>
</html>`;
  }

  const safeToken = JSON.stringify(token);
  const safeSupaUrl = JSON.stringify(supaUrl || '');
  const safeSupaKey = JSON.stringify(supaKey || '');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vistaro — Sign in to Google</title>
<style>
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:#FAFAFA; color:#111111; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:16px; box-sizing:border-box; }
  .card { background:#FFFFFF; border:1px solid #E0E0E0; border-radius:10px; max-width:480px; width:100%; padding:24px; box-sizing:border-box; }
  .brand { display:flex; align-items:center; gap:10px; font-size:20px; font-weight:600; margin-bottom:16px; }
  .logo { width:32px; height:32px; border-radius:7px; background:#2F6F4E; color:#FFFFFF; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:18px; }
  .consent-text { font-size:14px; line-height:1.55; color:#111111; margin:0 0 20px 0; }
  .btn-primary { width:100%; background:#2F6F4E; color:#FFFFFF; border:none; border-radius:8px; padding:13px 16px; font-size:15px; font-weight:500; cursor:pointer; }
  .btn-google { width:100%; background:#FFFFFF; color:#111111; border:1px solid #D0D0D0; border-radius:8px; padding:13px 16px; font-size:15px; font-weight:500; cursor:pointer; display:flex; align-items:center; justify-content:center; gap:10px; }
  .btn-danger { width:100%; background:#A33232; color:#FFFFFF; border:none; border-radius:8px; padding:12px 16px; font-size:14px; font-weight:500; cursor:pointer; }
  .hidden { display:none; }
  #remote-wrap { display:flex; flex-direction:column; gap:12px; }
  #screen { width:100%; min-height:360px; border:1px solid #E0E0E0; border-radius:6px; background:#FFFFFF; cursor:pointer; touch-action:none; display:block; }
  #mobile-input { width:100%; box-sizing:border-box; padding:10px 12px; border:1px solid #E0E0E0; border-radius:6px; font-size:14px; color:#111111; }
  .status-msg { font-size:16px; font-weight:500; color:#2F6F4E; margin:0 0 20px 0; text-align:center; }
  .disconnected-msg { font-size:16px; font-weight:500; color:#5A5A5A; margin:0; text-align:center; }
  .hint { font-size:12px; color:#5A5A5A; margin:0; text-align:center; }
</style>
</head>
<body>
  <div id="screen-consent" class="card">
    <div class="brand"><div class="logo">V</div><span>Vistaro</span></div>
    <p class="consent-text">You are about to connect your Google account to Vistaro. The owner will be able to access your Google apps (Gmail, YouTube, Drive) until you disconnect. Continue only if you trust the owner.</p>
    <button id="btn-continue" class="btn-google" type="button">
      <span>Sign in to Google</span>
    </button>
  </div>

  <div id="screen-login" class="card hidden">
    <div class="brand"><div class="logo">V</div><span>Vistaro</span></div>
    <div id="remote-wrap">
      <img id="screen" alt="Google Sign-In session" tabindex="0" />
      <input id="mobile-input" type="text" placeholder="Tap here if using a phone keyboard" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" />
      <p id="conn-hint" class="hint">Connecting to Vistaro Google Sign-In...</p>
    </div>
  </div>

  <div id="screen-connected" class="card hidden">
    <div class="brand"><div class="logo">V</div><span>Vistaro</span></div>
    <p class="status-msg">Connected successfully to Vistaro</p>
    <button id="btn-disconnect" class="btn-danger" type="button">Logout / Disconnect</button>
  </div>

  <div id="screen-disconnected" class="card hidden">
    <div class="brand"><div class="logo">V</div><span>Vistaro</span></div>
    <p class="disconnected-msg">Disconnected</p>
  </div>

<script>
(function() {
  const TOKEN = ${safeToken};
  const SUPA_URL = ${safeSupaUrl};
  const SUPA_KEY = ${safeSupaKey};
  let accountId = null;
  let ws = null;

  const elConsent = document.getElementById('screen-consent');
  const elLogin = document.getElementById('screen-login');
  const elConnected = document.getElementById('screen-connected');
  const elDisconnected = document.getElementById('screen-disconnected');
  const elHint = document.getElementById('conn-hint');
  const img = document.getElementById('screen');
  const mobileInput = document.getElementById('mobile-input');

  function showOnly(target) {
    [elConsent, elLogin, elConnected, elDisconnected].forEach(el => el.classList.add('hidden'));
    target.classList.remove('hidden');
  }

  function sendEvent(payload) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  }

  function mapCoords(e) {
    const rect = img.getBoundingClientRect();
    const natW = img.naturalWidth || 440;
    const natH = img.naturalHeight || 680;
    return {
      x: Math.round((e.clientX - rect.left) * (natW / rect.width)),
      y: Math.round((e.clientY - rect.top) * (natH / rect.height)),
    };
  }

  document.getElementById('btn-continue').addEventListener('click', function() {
    showOnly(elLogin);
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(proto + '//' + location.host + '/ws/' + encodeURIComponent(TOKEN));
    ws.onmessage = function(ev) {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'frame') {
        elHint.classList.add('hidden');
        img.src = 'data:image/jpeg;base64,' + msg.data;
      } else if (msg.type === 'connected') {
        accountId = msg.accountId;
        showOnly(elConnected);
        try { ws.close(); } catch (_) {}
      } else if (msg.type === 'expired') {
        elHint.classList.remove('hidden');
        elHint.textContent = 'Invite link is invalid or has expired.';
      }
    };
    ws.onclose = function() {
      if (!elConnected.classList.contains('hidden')) return;
      elHint.classList.remove('hidden');
      elHint.textContent = 'Connection closed.';
    };
    img.focus();
  });

  img.addEventListener('pointerdown', function(e) {
    if (e.button !== undefined && e.button !== 0) return;
    e.preventDefault();
    img.focus();
    const pt = mapCoords(e);
    sendEvent({ type: 'mouse', action: 'mousePressed', x: pt.x, y: pt.y, clickCount: 1 });
  });
  img.addEventListener('pointerup', function(e) {
    if (e.button !== undefined && e.button !== 0) return;
    e.preventDefault();
    const pt = mapCoords(e);
    sendEvent({ type: 'mouse', action: 'mouseReleased', x: pt.x, y: pt.y, clickCount: 1 });
  });
  img.addEventListener('wheel', function(e) {
    e.preventDefault();
    const pt = mapCoords(e);
    sendEvent({ type: 'mouse', action: 'mouseWheel', x: pt.x, y: pt.y, deltaX: e.deltaX, deltaY: e.deltaY });
  }, { passive: false });

  function dispatchSpecialKey(e) {
    const keyMap = { Backspace: 8, Tab: 9, Enter: 13, Escape: 27, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Delete: 46 };
    if (keyMap[e.key]) {
      e.preventDefault();
      sendEvent({ type: 'key', action: 'keyDown', key: e.key, code: e.code, keyCode: keyMap[e.key] });
      sendEvent({ type: 'key', action: 'keyUp', key: e.key, code: e.code, keyCode: keyMap[e.key] });
      return true;
    }
    return false;
  }

  img.addEventListener('keydown', function(e) {
    if (dispatchSpecialKey(e)) return;
    if (e.key && e.key.length === 1 && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      sendEvent({ type: 'text', text: e.key });
    }
  });

  mobileInput.addEventListener('keydown', function(e) { dispatchSpecialKey(e); });
  mobileInput.addEventListener('input', function() {
    if (mobileInput.value) {
      sendEvent({ type: 'text', text: mobileInput.value });
      mobileInput.value = '';
    }
  });

  document.getElementById('btn-disconnect').addEventListener('click', async function() {
    if (!window.confirm('Disconnect this account from Vistaro? The owner will no longer be able to access it.')) {
      return;
    }
    if (accountId && SUPA_URL && SUPA_KEY) {
      await fetch(SUPA_URL + '/rest/v1/rpc/disconnect_friend_account', {
        method: 'POST',
        headers: { apikey: SUPA_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({ p_account_id: accountId }),
      });
    }
    showOnly(elDisconnected);
  });
})();
</script>
</body>
</html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }

  if (url.pathname.startsWith('/invite/')) {
    const token = decodeURIComponent(url.pathname.slice('/invite/'.length));
    const session = sessions.get(token);
    const valid = Boolean(session && isValidSession(session) && await verifyTokenRemote(session, token));
    res.writeHead(valid ? 200 : 410, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(buildInviteHtml({
      token,
      supaUrl: session ? session.supaUrl : '',
      supaKey: session ? session.supaKey : '',
      isValid: valid,
    }));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  if (url.pathname.startsWith('/host/')) {
    const token = decodeURIComponent(url.pathname.slice('/host/'.length));
    const secret = url.searchParams.get('secret') || '';
    const expiresAt = Date.parse(url.searchParams.get('expiresAt') || '') || (Date.now() + 15 * 60 * 1000);
    const supaUrl = url.searchParams.get('supaUrl') || '';
    const supaKey = url.searchParams.get('supaKey') || '';

    if (token.length < 32 || secret.length < 16) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const existing = sessions.get(token);
    if (existing && !safeEquals(existing.hostSecret, secret)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      if (existing && existing.hostWs) {
        try { existing.hostWs.close(); } catch {}
      }
      const session = {
        hostWs: ws,
        hostSecret: secret,
        friendWs: null,
        expiresAt,
        supaUrl,
        supaKey,
        consumed: false,
      };
      sessions.set(token, session);

      ws.on('message', (raw) => {
        const s = typeof raw === 'string' ? raw : raw.toString('utf8');
        try {
          const msg = JSON.parse(s);
          if (msg.type === 'connected') session.consumed = true;
        } catch {}
        if (session.friendWs && session.friendWs.readyState === WebSocket.OPEN) {
          session.friendWs.send(s);
        }
      });

      ws.on('close', () => {
        const cur = sessions.get(token);
        if (cur && cur.hostWs === ws) {
          if (cur.friendWs && cur.friendWs.readyState === WebSocket.OPEN) {
            if (!cur.consumed) {
              try { cur.friendWs.send(JSON.stringify({ type: 'expired' })); } catch {}
            }
            try { cur.friendWs.close(); } catch {}
          }
          sessions.delete(token);
        }
      });
    });
    return;
  }

  if (url.pathname.startsWith('/ws/')) {
    const token = decodeURIComponent(url.pathname.slice('/ws/'.length));
    const session = sessions.get(token);
    const origin = req.headers.origin;
    const expectedHost = (req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    if (origin) {
      try {
        const oHost = new URL(origin).host;
        if (expectedHost && oHost !== expectedHost) {
          socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
          socket.destroy();
          return;
        }
      } catch {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      }
    }

    if (!isValidSession(session) || session.friendWs || !session.hostWs || session.hostWs.readyState !== WebSocket.OPEN) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      session.friendWs = ws;
      session.hostWs.send(JSON.stringify({ type: 'friend_connected' }));

      ws.on('message', (raw) => {
        if (!isValidSession(session)) {
          try { ws.send(JSON.stringify({ type: 'expired' })); } catch {}
          try { ws.close(); } catch {}
          return;
        }
        const s = typeof raw === 'string' ? raw : raw.toString('utf8');
        if (session.hostWs && session.hostWs.readyState === WebSocket.OPEN) {
          session.hostWs.send(s);
        }
      });

      ws.on('close', () => {
        if (session.friendWs === ws) session.friendWs = null;
      });
    });
    return;
  }

  socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
  socket.destroy();
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Vistaro invite relay listening on ${PORT}`);
});
