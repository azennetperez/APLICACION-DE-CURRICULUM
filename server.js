// server.js - Servidor sin dependencias (Node 18 o superior).
// Guarda TODO en archivos dentro de la carpeta data/: un JSON por alumno y sus archivos subidos.
// Uso:  node server.js   ->   http://localhost:3000
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const USUARIOS = path.join(DATA, 'usuarios'), INDICE = path.join(DATA, 'indice.json');
fs.mkdirSync(USUARIOS, { recursive: true, mode: 0o700 });

/* ---------- Cifrado opcional en disco (AES-256-GCM) ----------
   Se activa si se inicia con la variable CLAVE_DATOS. Sin ella, los .json quedan legibles. */
const CLAVE = process.env.CLAVE_DATOS ? crypto.scryptSync(process.env.CLAVE_DATOS, 'rdcvv-sal', 32) : null;
const MAGIA = Buffer.from('ENC1');
const guardarArchivo = (ruta, buf) => {
  if (CLAVE) {
    const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', CLAVE, iv);
    buf = Buffer.concat([MAGIA, iv, c.update(buf), c.final(), c.getAuthTag()]);
  }
  fs.writeFileSync(ruta + '.tmp', buf, { mode: 0o600 });
  fs.renameSync(ruta + '.tmp', ruta); // escritura atómica: nunca queda un archivo a medias
};
const leerArchivo = ruta => {
  const buf = fs.readFileSync(ruta);
  if (!buf.subarray(0, 4).equals(MAGIA)) return buf;
  if (!CLAVE) throw new Error('Los datos están cifrados: inicia el servidor con CLAVE_DATOS');
  const d = crypto.createDecipheriv('aes-256-gcm', CLAVE, buf.subarray(4, 16));
  d.setAuthTag(buf.subarray(buf.length - 16));
  return Buffer.concat([d.update(buf.subarray(16, buf.length - 16)), d.final()]);
};
const leerJSON = (ruta, def) => { try { return JSON.parse(leerArchivo(ruta)); } catch (e) { if (e.code === 'ENOENT') return def; throw e; } };
const guardarJSON = (ruta, obj) => guardarArchivo(ruta, Buffer.from(JSON.stringify(obj, null, 2)));

/* ---------- Utilidades ---------- */
const log = m => fs.appendFile(path.join(DATA, 'registro.log'), new Date().toISOString() + ' ' + m + '\n', { mode: 0o600 }, () => {});
const dirDe = id => path.join(USUARIOS, id);
const CABECERAS = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};
const responder = (res, code, obj) => {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, { ...CABECERAS, 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length });
  res.end(b);
};
const cuerpo = (req, max) => new Promise((ok, no) => {
  const partes = []; let n = 0, listo = false;
  req.on('data', c => {
    n += c.length;
    if (n > max) { if (!listo) { listo = true; no(Object.assign(new Error('El archivo o los datos son demasiado grandes.'), { codigo: 413 })); } return; }
    partes.push(c);
  });
  req.on('end', () => !listo && ok(Buffer.concat(partes)));
  req.on('error', no);
});

/* ---------- Contraseñas, sesiones y límite de intentos ---------- */
const hash = (pw, sal) => crypto.scryptSync(pw, sal, 64);
const sesiones = new Map(); // token -> { id, exp }
const crearSesion = (req, res, id) => {
  const t = crypto.randomBytes(32).toString('hex');
  sesiones.set(t, { id, exp: Date.now() + 8 * 3600e3 });
  const seguro = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${seguro}`);
};
const sesionDe = req => {
  const m = /(?:^|;\s*)sid=([0-9a-f]{64})/.exec(req.headers.cookie || '');
  const s = m && sesiones.get(m[1]);
  if (s && s.exp > Date.now()) return { id: s.id, token: m[1] };
  if (m) sesiones.delete(m[1]);
  return null;
};
setInterval(() => { for (const [t, s] of sesiones) if (s.exp < Date.now()) sesiones.delete(t); }, 600e3).unref();
const intentos = new Map(); // ip -> { n, hasta }
const bloqueado = req => { const x = intentos.get(req.socket.remoteAddress); return !!x && x.hasta > Date.now() && x.n >= 10; };
const fallo = req => {
  const ip = req.socket.remoteAddress, x = intentos.get(ip);
  if (!x || x.hasta < Date.now()) intentos.set(ip, { n: 1, hasta: Date.now() + 15 * 60e3 }); else x.n++;
};

/* ---------- Validación de datos y archivos ---------- */
const CAMPOS = ['perfil', 'academica', 'extra', 'laboral', 'proyectos', 'tecnicas', 'blandas', 'blandasExtra'];
const limpiar = (v, d = 0) => { // solo texto corto, números y listas; nada de claves raras
  if (d > 4) return null;
  if (typeof v === 'string') return v.slice(0, 2000);
  if (typeof v === 'number' || typeof v === 'boolean') return v;
  if (Array.isArray(v)) return v.slice(0, 100).map(x => limpiar(x, d + 1));
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).slice(0, 40)) if (/^[A-Za-z][A-Za-z_]{0,29}$/.test(k)) o[k] = limpiar(v[k], d + 1);
    return o;
  }
  return null;
};
const TIPOS = { foto: [3, 'img'], video: [100, 'vid'], ine: [15, 'doc'], acta: [15, 'doc'], cert: [15, 'doc'], constancia: [15, 'doc'], evidencia: [15, 'doc'] }; // [MB, clase]
const FIRMAS = [ // se revisa el contenido real del archivo, no solo su nombre
  { ext: 'jpg', mime: 'image/jpeg', clases: 'img doc', ok: b => b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF },
  { ext: 'png', mime: 'image/png', clases: 'img doc', ok: b => b.subarray(1, 4).toString() === 'PNG' },
  { ext: 'webp', mime: 'image/webp', clases: 'img doc', ok: b => b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP' },
  { ext: 'pdf', mime: 'application/pdf', clases: 'doc', ok: b => b.subarray(0, 4).toString() === '%PDF' },
  { ext: 'mp4', mime: 'video/mp4', clases: 'vid', ok: b => b.subarray(4, 8).toString() === 'ftyp' },
  { ext: 'webm', mime: 'video/webm', clases: 'vid', ok: b => b[0] === 0x1A && b[1] === 0x45 && b[2] === 0xDF && b[3] === 0xA3 },
];
const MIME = Object.fromEntries(FIRMAS.map(f => [f.ext, f.mime]));
const base = () => ({ perfil: {}, academica: {}, extra: [], laboral: [], proyectos: [], tecnicas: [], blandas: [], blandasExtra: [] });
const ESTATICOS = /^\/(index\.html|styles\.css|sw\.js|manifest\.json|icon[\w-]*\.(svg|png))$/; // lo único que se publica
const TIPOS_EST = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', json: 'application/json', svg: 'image/svg+xml', png: 'image/png' };

/* ---------- Rutas ---------- */
http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), ruta = url.pathname;
    if (!ruta.startsWith('/api/')) { // archivos de la app
      const f = ruta === '/' ? '/index.html' : ruta;
      if (req.method !== 'GET' || !ESTATICOS.test(f)) { res.writeHead(404, CABECERAS); return res.end('No encontrado'); }
      return fs.readFile(path.join(__dirname, f), (e, b) => {
        if (e) { res.writeHead(404, CABECERAS); return res.end('No encontrado'); }
        res.writeHead(200, { ...CABECERAS, 'Cache-Control': 'no-cache', 'Content-Type': TIPOS_EST[f.split('.').pop()] });
        res.end(b);
      });
    }
    // Protección contra peticiones falsas desde otros sitios (CSRF)
    if (req.method !== 'GET' && req.headers['x-rdcvv'] !== '1') return responder(res, 403, { error: 'Petición no permitida.' });
    if (req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) return responder(res, 403, { error: 'Origen no permitido.' });

    if (req.method === 'POST' && (ruta === '/api/registro' || ruta === '/api/login')) {
      if (bloqueado(req)) return responder(res, 429, { error: 'Demasiados intentos. Espera 15 minutos.' });
      const b = JSON.parse((await cuerpo(req, 5000)).toString() || '{}');
      const pw = String(b.password || ''), c = String(b.contacto || '').trim().toLowerCase();
      const esCorreo = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(c), tel = c.replace(/[\s()-]/g, '');
      const clave = esCorreo ? c : tel;
      if (!esCorreo && !/^\d{10}$/.test(tel)) return responder(res, 400, { error: 'Escribe un correo válido o un teléfono de 10 dígitos.' });
      if (pw.length < 8 || pw.length > 100) return responder(res, 400, { error: 'La contraseña debe tener entre 8 y 100 caracteres.' });
      const indice = leerJSON(INDICE, {});
      if (ruta === '/api/registro') {
        const nombre = String(b.nombre || '').trim();
        if (nombre.length < 3 || nombre.length > 80) return responder(res, 400, { error: 'Escribe tu nombre completo.' });
        if (indice[clave]) return responder(res, 409, { error: 'Ya existe una cuenta con ese correo o teléfono.' });
        const id = crypto.randomBytes(8).toString('hex'), sal = crypto.randomBytes(16).toString('hex');
        fs.mkdirSync(path.join(dirDe(id), 'archivos'), { recursive: true, mode: 0o700 });
        guardarJSON(path.join(dirDe(id), 'cuenta.json'), { id, contacto: clave, sal, hash: hash(pw, sal).toString('hex'), creado: new Date().toISOString() });
        const datos = base(); datos.perfil.nombre = nombre; datos.perfil[esCorreo ? 'correo' : 'telefono'] = clave;
        guardarJSON(path.join(dirDe(id), 'datos.json'), datos);
        indice[clave] = id; guardarJSON(INDICE, indice);
        crearSesion(req, res, id); log('registro usuario=' + id);
        return responder(res, 201, { datos });
      }
      const id = indice[clave], cta = id && leerJSON(path.join(dirDe(id), 'cuenta.json'), null);
      const h = hash(pw, cta ? cta.sal : 'sal-falsa'); // siempre se calcula, para no revelar si la cuenta existe
      if (!cta || !crypto.timingSafeEqual(h, Buffer.from(cta.hash, 'hex'))) { fallo(req); log('inicio de sesión fallido'); return responder(res, 401, { error: 'Correo, teléfono o contraseña incorrectos.' }); }
      crearSesion(req, res, id); log('inicio de sesión usuario=' + id);
      return responder(res, 200, { datos: { ...base(), ...leerJSON(path.join(dirDe(id), 'datos.json'), {}) } });
    }

    if (req.method === 'POST' && ruta === '/api/salir') {
      const s = sesionDe(req); if (s) sesiones.delete(s.token);
      res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
      return responder(res, 200, { ok: true });
    }

    const s = sesionDe(req); // desde aquí todo requiere haber iniciado sesión
    if (!s) return responder(res, 401, { error: 'Inicia sesión para continuar.' });
    const datosRuta = path.join(dirDe(s.id), 'datos.json');

    if (req.method === 'GET' && ruta === '/api/yo') return responder(res, 200, { datos: { ...base(), ...leerJSON(datosRuta, {}) } });

    if (req.method === 'PUT' && ruta === '/api/datos') {
      const b = JSON.parse((await cuerpo(req, 300000)).toString() || '{}'), d = base();
      for (const k of CAMPOS) { const v = limpiar(b[k]); if (Array.isArray(d[k]) ? Array.isArray(v) : v && typeof v === 'object' && !Array.isArray(v)) d[k] = v; }
      guardarJSON(datosRuta, d);
      return responder(res, 200, { ok: true });
    }

    if (req.method === 'POST' && ruta === '/api/archivo') {
      const tipo = url.searchParams.get('tipo'), t = TIPOS[tipo];
      if (!t) return responder(res, 400, { error: 'Tipo de archivo no válido.' });
      const buf = await cuerpo(req, t[0] * 1048576), f = FIRMAS.find(x => x.clases.includes(t[1]) && x.ok(buf));
      if (!f) return responder(res, 415, { error: t[1] === 'vid' ? 'El video debe ser MP4 o WebM.' : t[1] === 'img' ? 'Elige una imagen JPG o PNG.' : 'El archivo debe ser PDF, JPG o PNG.' });
      const nombre = `${tipo}-${crypto.randomBytes(8).toString('hex')}.${f.ext}`;
      guardarArchivo(path.join(dirDe(s.id), 'archivos', nombre), buf);
      log(`archivo ${tipo} usuario=${s.id}`);
      return responder(res, 201, { nombre });
    }

    const m = /^\/api\/archivo\/([a-z]+-[0-9a-f]{16}\.(?:jpg|png|webp|pdf|mp4|webm))$/.exec(ruta); // el nombre no puede salirse de la carpeta
    if (m && (req.method === 'GET' || req.method === 'DELETE')) {
      const archivo = path.join(dirDe(s.id), 'archivos', m[1]); // solo la carpeta del propio usuario
      if (!fs.existsSync(archivo)) return responder(res, 404, { error: 'No encontrado.' });
      if (req.method === 'DELETE') { fs.unlinkSync(archivo); return responder(res, 200, { ok: true }); }
      const b = leerArchivo(archivo);
      res.writeHead(200, { ...CABECERAS, 'Cache-Control': 'private, no-store', 'Content-Type': MIME[m[1].split('.').pop()], 'Content-Length': b.length });
      return res.end(b);
    }
    responder(res, 404, { error: 'No encontrado.' });
  } catch (e) {
    log('error: ' + e.message);
    if (!res.headersSent) responder(res, e.codigo || (e instanceof SyntaxError ? 400 : 500), { error: e.codigo ? e.message : 'No se pudo completar la solicitud.' });
  }
}).listen(PORT, () => {
  console.log(`Servidor listo: http://localhost:${PORT}`);
  console.log(CLAVE ? 'Cifrado en disco: ACTIVADO' : 'Aviso: los datos se guardan SIN cifrar. Para cifrarlos inicia con CLAVE_DATOS="una frase larga".');
});
