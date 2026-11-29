/* local-api.js
 * Reemplaza a server.js: intercepta las llamadas a /api/... de la app y guarda todo
 * en el propio dispositivo (IndexedDB). Las contraseñas se guardan con PBKDF2-SHA256.
 * Debe cargarse ANTES del <script> principal de index.html.
 */
(() => {
  const G = globalThis;
  const origFetch = G.fetch ? G.fetch.bind(G) : null;
  const enc = new TextEncoder();
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
  const json = (obj, status = 200) =>
    new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json' } });
  const fail = (status, error) => json({ error }, status);

  // ---- Sesión (se recuerda en este dispositivo) ----
  const SES = 'rdcvv_sesion';
  let mem = null;
  const ses = {
    get() { try { return G.localStorage.getItem(SES); } catch { return mem; } },
    set(v) { mem = v; try { G.localStorage.setItem(SES, v); } catch {} },
    del() { mem = null; try { G.localStorage.removeItem(SES); } catch {} },
  };

  // ---- Base de datos local (IndexedDB) ----
  let dbp;
  const db = () => (dbp ||= new Promise((ok, no) => {
    const r = indexedDB.open('rdcvv', 1);
    r.onupgradeneeded = () => {
      const d = r.result;
      d.createObjectStore('cuentas', { keyPath: 'id' });
      d.createObjectStore('datos', { keyPath: 'id' });
      d.createObjectStore('archivos', { keyPath: 'nombre' }).createIndex('uid', 'uid');
    };
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  }));
  const tx = async (store, mode, fn) => {
    const d = await db();
    return new Promise((ok, no) => {
      const t = d.transaction(store, mode);
      const req = fn(t.objectStore(store));
      t.oncomplete = () => ok(req && req.result);
      t.onerror = t.onabort = () => no(t.error);
    });
  };

  // ---- Contraseñas y contacto ----
  const ITER = 210000;
  const derivar = async (pass, salt) =>
    hex(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: ITER },
      await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']),
      256));
  const norm = c => {
    c = String(c || '').trim();
    return /^[\d\s()-]+$/.test(c) ? c.replace(/\D/g, '') : c.toLowerCase();
  };
  const idDe = async c => hex(await crypto.subtle.digest('SHA-256', enc.encode(norm(c)))).slice(0, 32);
  const esTel = c => /^\d{10}$/.test(norm(c));

  // ---- Archivos: direcciones temporales para <img> y <video> ----
  const urls = new Map();
  G.RDCVV_URL = n => urls.get(n) || '';
  const soltarUrls = () => { urls.forEach(u => URL.revokeObjectURL(u)); urls.clear(); };
  const precargar = async uid => {
    soltarUrls();
    const lista = await tx('archivos', 'readonly', s => s.index('uid').getAll(uid));
    (lista || []).forEach(a => urls.set(a.nombre, URL.createObjectURL(a.blob)));
  };
  const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'application/pdf': '.pdf', 'video/mp4': '.mp4', 'video/webm': '.webm', 'video/quicktime': '.mov' };

  const datosDe = async uid => (await tx('datos', 'readonly', s => s.get(uid)))?.datos || {};

  const abrir = async uid => {
    await precargar(uid);
    try { navigator.storage?.persist?.(); } catch {}
    return json({ datos: await datosDe(uid) });
  };

  // ---- Rutas /api/... ----
  const ruta = async (metodo, path, qs, init) => {
    const cuerpo = () => { try { return JSON.parse(init.body || '{}'); } catch { return {}; } };

    if (metodo === 'POST' && path === '/api/registro') {
      const { nombre, contacto, password } = cuerpo();
      if (!nombre || !contacto || !password) return fail(400, 'Faltan datos.');
      const id = await idDe(contacto);
      if (await tx('cuentas', 'readonly', s => s.get(id)))
        return fail(409, 'Ya existe una cuenta con ese correo o teléfono.');
      const salt = rnd(16);
      const hash = await derivar(password, salt);
      await tx('cuentas', 'readwrite', s => s.put({ id, salt, hash, creada: Date.now() }));
      const perfil = { nombre: String(nombre).trim() };
      perfil[esTel(contacto) ? 'telefono' : 'correo'] = norm(contacto);
      const datos = { perfil, academica: {}, extra: [], laboral: [], proyectos: [], tecnicas: [], blandas: [], blandasExtra: [] };
      await tx('datos', 'readwrite', s => s.put({ id, datos }));
      ses.set(id);
      return abrir(id);
    }

    if (metodo === 'POST' && path === '/api/login') {
      const { contacto, password } = cuerpo();
      const id = await idDe(contacto);
      const c = await tx('cuentas', 'readonly', s => s.get(id));
      if (!c || (await derivar(String(password || ''), c.salt)) !== c.hash)
        return fail(401, 'Correo o teléfono y contraseña no coinciden.');
      ses.set(id);
      return abrir(id);
    }

    if (metodo === 'POST' && path === '/api/salir') {
      ses.del();
      soltarUrls();
      return json({ ok: true });
    }

    // Desde aquí hace falta tener la sesión iniciada
    const uid = ses.get();
    if (!uid || !(await tx('cuentas', 'readonly', s => s.get(uid)))) return fail(401, 'Inicia sesión.');

    if (metodo === 'GET' && path === '/api/yo') return abrir(uid);

    if (metodo === 'PUT' && path === '/api/datos') {
      await tx('datos', 'readwrite', s => s.put({ id: uid, datos: cuerpo() }));
      return json({ ok: true });
    }

    if (metodo === 'POST' && path === '/api/archivo') {
      const tipo = String(qs.get('tipo') || 'archivo').replace(/[^\w-]/g, '') || 'archivo';
      const t = new Headers(init.headers).get('content-type') || init.body?.type || 'application/octet-stream';
      const blob = new Blob([init.body], { type: t });
      const nombre = tipo + '-' + rnd(6) + (EXT[t] || '');
      await tx('archivos', 'readwrite', s => s.put({ nombre, uid, blob }));
      urls.set(nombre, URL.createObjectURL(blob));
      return json({ nombre });
    }

    const m = path.match(/^\/api\/archivo\/([\w.-]+)$/);
    if (m) {
      const rec = await tx('archivos', 'readonly', s => s.get(m[1]));
      if (!rec || rec.uid !== uid) return fail(404, 'No se encontró el archivo.');
      if (metodo === 'GET') return new Response(rec.blob, { headers: { 'content-type': rec.blob.type } });
      if (metodo === 'DELETE') {
        await tx('archivos', 'readwrite', s => s.delete(m[1]));
        if (urls.has(m[1])) { URL.revokeObjectURL(urls.get(m[1])); urls.delete(m[1]); }
        return json({ ok: true });
      }
    }
    return fail(404, 'Ruta no encontrada.');
  };

  // ---- Intercepta fetch solo para /api/... ----
  G.fetch = (input, init = {}) => {
    const u = new URL(typeof input === 'string' ? input : input.url, G.location.href);
    if (u.origin !== G.location.origin || !u.pathname.startsWith('/api/')) return origFetch(input, init);
    return ruta((init.method || 'GET').toUpperCase(), u.pathname, u.searchParams, init)
      .catch(e => fail(500, 'No se pudo guardar en este dispositivo: ' + (e && e.message ? e.message : 'error desconocido')));
  };
})();
