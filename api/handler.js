import { createHmac, createHash, randomBytes, timingSafeEqual, scryptSync } from 'node:crypto';

const COOKIE = 'izin_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const json = (res, status, data) => res.status(status).setHeader('Content-Type', 'application/json; charset=utf-8').setHeader('Cache-Control', 'no-store').json(data);
const env = (key) => {
  const value = process.env[key];
  if (!value) throw new Error(`Server configuration is missing: ${key}`);
  return value;
};
const fail = (message, status = 400) => Object.assign(new Error(message), { status });

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${createHmac('sha256', env('AUTH_SECRET')).update(body).digest('base64url')}`;
}
function verify(token) {
  try {
    const [body, signature] = String(token || '').split('.');
    if (!body || !signature) return null;
    const expected = createHmac('sha256', env('AUTH_SECRET')).update(body).digest();
    const actual = Buffer.from(signature, 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return claims.exp > Date.now() ? claims : null;
  } catch { return null; }
}
function setSession(res, claims) {
  const secure = ' Secure;';
  res.setHeader('Set-Cookie', `${COOKIE}=${sign({ ...claims, exp: Date.now() + SESSION_MS })}; HttpOnly;${secure} SameSite=Lax; Path=/; Max-Age=${Math.floor(SESSION_MS / 1000)}`);
}
function clearSession(res) {
  const secure = ' Secure;';
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly;${secure} SameSite=Lax; Path=/; Max-Age=0`);
}
function getSession(req) {
  const item = (req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith(`${COOKIE}=`));
  return item ? verify(item.slice(COOKIE.length + 1)) : null;
}
function normalizeRow(row) {
  if (!row) return row;
  if (typeof row.data === 'string') { try { row.data = JSON.parse(row.data); } catch { row.data = {}; } }
  if ('locked' in row) row.locked = !!row.locked;
  return row;
}
function sqlError(error) {
  const message = String(error?.message || error);
  if (/UNIQUE constraint failed/i.test(message)) {
    const field = /app_users\.serial/i.test(message) ? 'serial' : 'name';
    throw Object.assign(new Error(field + ' conflict'), { dbCode: '23505', dbMessage: field + ' unique' });
  }
  throw error;
}
async function getUser(d1, id) {
  return normalizeRow(await d1.prepare('SELECT * FROM app_users WHERE id = ?').bind(Number(id)).first());
}
async function db(d1, path, options = {}) {
  if (!d1) throw new Error('Cloudflare D1 binding DB is not configured.');
  const [resource, query = ''] = String(path).split('?');
  const params = new URLSearchParams(query);
  const method = options.method || 'GET';
  const body = options.body ? JSON.parse(options.body) : {};
  if (resource === 'app_settings') {
    if (method === 'POST') {
      await d1.prepare('INSERT INTO app_settings (key, value) VALUES (?, ?)').bind(String(body.key), String(body.value)).run();
      return [{ key: String(body.key), value: String(body.value) }];
    }
    const key = params.get('key')?.replace(/^eq\./, '');
    if (method === 'PATCH') {
      if (key !== undefined && key !== null) await d1.prepare('UPDATE app_settings SET value = ? WHERE key = ?').bind(String(body.value), key).run();
      return [];
    }
    if (key !== undefined && key !== null) {
      const row = await d1.prepare('SELECT key, value FROM app_settings WHERE key = ?').bind(key).first();
      return row ? [row] : [];
    }
    return [];
  }
  if (resource !== 'app_users') throw new Error('Unsupported D1 data operation');
  const allowed = new Set(['id','serial','first_name','last_name','role','locked','data','created_at','updated_at']);
  const filters = [], values = [];
  for (const [key, value] of params.entries()) {
    if (!allowed.has(key)) continue;
    const match = value.match(/^eq\.(.*)$/);
    if (!match) continue;
    filters.push(key + ' = ?');
    values.push(key === 'id' ? Number(match[1]) : key === 'locked' ? (match[1] === 'true' ? 1 : 0) : match[1]);
  }
  const where = filters.length ? ' WHERE ' + filters.join(' AND ') : '';
  if (method === 'POST') {
    const now = new Date().toISOString();
    try {
      const row = await d1.prepare('INSERT INTO app_users (serial, first_name, last_name, role, locked, data, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?) RETURNING *')
        .bind(String(body.serial).trim(), body.first_name, body.last_name, body.role || 'user', JSON.stringify(body.data || {}), now, now).first();
      return [normalizeRow(row)];
    } catch (error) { sqlError(error); }
  }
  if (method === 'PATCH') {
    const result = await d1.prepare('SELECT * FROM app_users' + where).bind(...values).all();
    const rows = (result.results || []).map(normalizeRow);
    const patch = { ...body };
    if ('data' in patch) patch.data = JSON.stringify(patch.data || {});
    if ('locked' in patch) patch.locked = patch.locked ? 1 : 0;
    if ('id' in patch) patch.id = Number(patch.id);
    const keys = Object.keys(patch).filter(k => allowed.has(k) && k !== 'created_at');
    if (!keys.length) return rows;
    for (const row of rows) {
      const sets = keys.map(k => k + ' = ?'), binds = keys.map(k => patch[k]);
      if (!keys.includes('updated_at')) { sets.push('updated_at = ?'); binds.push(new Date().toISOString()); }
      binds.push(row.id);
      try { await d1.prepare('UPDATE app_users SET ' + sets.join(', ') + ' WHERE id = ?').bind(...binds).run(); }
      catch (error) { sqlError(error); }
    }
    return rows.map(row => normalizeRow({ ...row, ...body }));
  }
  if (method === 'DELETE') {
    const result = await d1.prepare('SELECT * FROM app_users' + where).bind(...values).all();
    const rows = (result.results || []).map(normalizeRow);
    await d1.prepare('DELETE FROM app_users' + where).bind(...values).run();
    return rows;
  }
  const order = params.get('order') === 'id.asc' ? ' ORDER BY id ASC' : '';
  const limit = Number(params.get('limit'));
  const limitSql = limit > 0 ? ' LIMIT ' + Math.min(limit, 1000) : '';
  const result = await d1.prepare('SELECT * FROM app_users' + where + order + limitSql).bind(...values).all();
  let rows = (result.results || []).map(normalizeRow);
  const select = params.get('select');
  if (select && select !== '*') {
    const fields = select.split(',').map(v => v.trim()).filter(f => allowed.has(f));
    rows = rows.map(row => Object.fromEntries(fields.filter(f => f in row).map(f => [f, row[f]])));
  }
  return rows;
}
async function getVerification(d1, id) {
  const row = await d1.prepare('SELECT * FROM access_code_requests WHERE id = ?').bind(id).first();
  return row ? { id:row.id, mode:row.mode, firstName:row.first_name, lastName:row.last_name, userId:row.user_id, code:row.code, status:row.status, createdAt:row.created_at, approvedAt:row.approved_at } : null;
}
async function deleteVerification(d1, id) {
  await d1.prepare('DELETE FROM access_code_requests WHERE id = ?').bind(id).run();
}
const hashPassword = password => scryptSync(String(password), env('PASSWORD_PEPPER'), 64).toString('hex');
function passwordMatches(password, storedHash) {
  try {
    const actual = Buffer.from(hashPassword(password), 'hex');
    const expected = Buffer.from(String(storedHash || ''), 'hex');
    return actual.length === expected.length && actual.length > 0 && timingSafeEqual(actual, expected);
  } catch { return false; }
}
function constantTimeTextEquals(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8');
  const right = Buffer.from(String(b || ''), 'utf8');
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right);
}
async function readSetting(d1, key) {
  const rows = await db(d1, `app_settings?select=value&key=eq.${encodeURIComponent(key)}&limit=1`);
  return rows[0]?.value ?? null;
}
async function writeSetting(d1, key, value) {
  if (!d1) throw new Error('Cloudflare D1 binding DB is not configured.');
  // Atomic upsert avoids read-then-insert races for admin state and settings.
  await d1.prepare(`
    INSERT INTO app_settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `).bind(String(key), String(value)).run();
  const saved = await d1.prepare('SELECT value FROM app_settings WHERE key = ?').bind(String(key)).first();
  if (!saved || saved.value !== String(value)) throw new Error(`D1 setting write verification failed: ${key}`);
  return true;
}
async function getAdminLearningState(d1) {
  const raw = await readSetting(d1, 'admin_learning_state');
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch { return {}; }
}
async function requireSession(req, d1, adminOnly = false) {
  const claims = getSession(req);
  if (!claims) throw fail('ابتدا وارد حساب شوید.', 401);
  if (adminOnly && claims.role !== 'admin') throw fail('دسترسی مدیر لازم است.', 403);
  if (claims.role !== 'admin') {
    const users = await db(d1, `app_users?select=id,locked&id=eq.${Number(claims.uid)}&limit=1`);
    if (!users[0] || users[0].locked) throw fail('این حساب فعال نیست. دوباره وارد شوید.', 401);
  }
  return claims;
}
function userDto(user) {
  return { id: user.id, serial: String(user.serial).trim(), firstName: user.first_name, lastName: user.last_name, role: 'user' };
}
function assertSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  const host = new URL(req.url).host;
  try { if (!host || new URL(origin).host !== host) throw fail('درخواست از مبدأ نامعتبر رد شد.', 403); }
  catch (error) { if (error.status) throw error; throw fail('مبدأ درخواست نامعتبر است.', 403); }
}
function validName(value) { return typeof value === 'string' && value.trim().length > 0 && value.trim().length <= 80; }
function validSerial(value) { return /^\d{4}$/.test(String(value || '')); }
function safeDemoConfig(value) {
  const src = value && typeof value === 'object' ? value : {};
  const overrides = src.demoOverrides && typeof src.demoOverrides === 'object' && !Array.isArray(src.demoOverrides) ? src.demoOverrides : {};
  const clean = {};
  for (const [key, val] of Object.entries(overrides)) if (/^[a-z0-9-]{1,60}$/i.test(key) && typeof val === 'boolean') clean[key] = val;
  return { demoMode: !!src.demoMode, demoOverrides: clean };
}
async function getDemoConfig(d1) {
  const raw = await readSetting(d1, 'global_demo_config');
  try { return safeDemoConfig(raw ? JSON.parse(raw) : null); } catch { return safeDemoConfig(null); }
}


function normalizeGermanKey(value) {
  return String(value || '').normalize('NFC').trim().toLocaleLowerCase('de-DE').replace(/\s+/g, ' ');
}
function vocabularyIdFor(lemma) {
  return 'gv_' + createHash('sha256').update(normalizeGermanKey(lemma)).digest('hex').slice(0, 24);
}
function parseJsonObject(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  if (typeof value === 'string') { try { const parsed = JSON.parse(value); return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}; } catch {} }
  return {};
}
async function upsertVocabularyEntry(d1, entry, source = null) {
  const lemma = String(entry?.lemma || '').trim();
  if (!lemma || lemma.length > 120) throw fail('شکل اصلی واژه معتبر نیست.');
  const normalized = normalizeGermanKey(lemma);
  const id = vocabularyIdFor(lemma);
  const now = new Date().toISOString();
  const pos = String(entry.partOfSpeech || entry.part_of_speech || 'other').slice(0, 32);
  await d1.prepare(`
    INSERT INTO german_vocabulary
      (id, lemma, normalized_lemma, translation_fa, part_of_speech, gender, article, plural, conjugations_json, adjective_declensions_json, metadata_json, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(normalized_lemma) DO UPDATE SET
      translation_fa = CASE WHEN excluded.translation_fa <> '' THEN excluded.translation_fa ELSE german_vocabulary.translation_fa END,
      part_of_speech = CASE WHEN excluded.part_of_speech <> 'other' THEN excluded.part_of_speech ELSE german_vocabulary.part_of_speech END,
      gender = COALESCE(excluded.gender, german_vocabulary.gender),
      article = COALESCE(excluded.article, german_vocabulary.article),
      plural = COALESCE(excluded.plural, german_vocabulary.plural),
      conjugations_json = CASE WHEN excluded.conjugations_json <> '{}' THEN excluded.conjugations_json ELSE german_vocabulary.conjugations_json END,
      adjective_declensions_json = CASE WHEN excluded.adjective_declensions_json <> '{}' THEN excluded.adjective_declensions_json ELSE german_vocabulary.adjective_declensions_json END,
      metadata_json = excluded.metadata_json,
      updated_at = excluded.updated_at
  `).bind(
    id, lemma, normalized, String(entry.translationFa || entry.fa || '').slice(0, 500), pos,
    entry.gender || null, entry.article || null, entry.plural || null,
    JSON.stringify(parseJsonObject(entry.conjugations || entry.verbData)),
    JSON.stringify(parseJsonObject(entry.adjectiveDeclensions || entry.adjData)),
    JSON.stringify(parseJsonObject(entry.metadata)), now, now
  ).run();
  const row = await d1.prepare('SELECT * FROM german_vocabulary WHERE normalized_lemma = ?').bind(normalized).first();
  const canonicalId = row.id;
  const forms = Array.isArray(entry.forms) ? entry.forms : [];
  const formStatements = [];
  for (const item of forms) {
    const form = typeof item === 'string' ? item : item?.form;
    if (!form || String(form).length > 120) continue;
    const f = typeof item === 'string' ? {} : item;
    formStatements.push(d1.prepare(`
      INSERT INTO german_vocabulary_forms (normalized_form, form, translation_fa, vocabulary_id, form_kind, tense, grammatical_person, grammar_case, article_type)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(normalized_form) DO UPDATE SET
        translation_fa = excluded.translation_fa, vocabulary_id = excluded.vocabulary_id, form = excluded.form,
        form_kind = excluded.form_kind, tense = excluded.tense,
        grammatical_person = excluded.grammatical_person,
        grammar_case = excluded.grammar_case, article_type = excluded.article_type
    `).bind(normalizeGermanKey(form), String(form), String(f.translationFa || ''), canonicalId, f.kind || 'inflection', f.tense || null, f.person || null, f.grammarCase || null, f.articleType || null));
  }
  if (formStatements.length) await d1.batch(formStatements);
  if (source && source.title && source.key) {
    const sourceId = 'gvs_' + createHash('sha256').update(String(source.key)).digest('hex').slice(0, 20);
    await d1.prepare(`
      INSERT INTO german_vocabulary_sources (id, source_key, title, source_type, metadata_json)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(source_key) DO UPDATE SET title=excluded.title, metadata_json=excluded.metadata_json
    `).bind(sourceId, String(source.key), String(source.title).slice(0, 180), String(source.type || 'lesson'), JSON.stringify(parseJsonObject(source.metadata))).run();
    const actualSource = await d1.prepare('SELECT id FROM german_vocabulary_sources WHERE source_key = ?').bind(String(source.key)).first();
    await d1.prepare(`
      INSERT OR IGNORE INTO german_vocabulary_source_links (vocabulary_id, source_id, section_ref)
      VALUES (?, ?, ?)
    `).bind(canonicalId, actualSource.id, String(source.section || '').slice(0, 180)).run();
    if (entry.example) {
      const exampleId = 'gve_' + createHash('sha256').update(canonicalId + '|' + actualSource.id + '|' + String(entry.example)).digest('hex').slice(0, 24);
      await d1.prepare(`
        INSERT OR IGNORE INTO german_vocabulary_examples (id, vocabulary_id, source_id, german_text, translation_fa, section_ref, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).bind(exampleId, canonicalId, actualSource.id, String(entry.example).slice(0, 2000), String(entry.exampleTranslation || '').slice(0, 2000), String(source.section || '').slice(0, 180), now).run();
    }
  }
  return row;
}

export default async function handler(req, res) {
  try {
    // Cloudflare Worker routes API requests by URL path; query parameters never select the handler.
    const requestPath = new URL(req.url).pathname;
    const path = requestPath.replace(/^\/api(?=\/|$)/, '') || '/';
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) assertSameOrigin(req);
    if (req.body && JSON.stringify(req.body).length > 1_000_000) throw fail('حجم اطلاعات ارسالی بیش از حد مجاز است.', 413);

    if (path === '/health' && req.method === 'GET') {
      // A minimal, non-sensitive readiness check. It never returns environment values.
      await db(req.env.DB, 'app_users?select=id&limit=1');
      // Fail readiness if the dedicated access-code migration has not been applied.
      await req.env.DB.prepare('SELECT id FROM access_code_requests LIMIT 1').first();
      return json(res, 200, { ok: true, storage: 'd1', accessCodes: 'ready' });
    }


    if (path === '/vocabulary/lookup' && req.method === 'GET') {
      await requireSession(req, req.env.DB);
      const form = normalizeGermanKey(req.query?.form || req.query?.lemma || '');
      if (!form) throw fail('واژه برای جستجو ارسال نشده است.');
      const row = await req.env.DB.prepare(`
        SELECT v.* FROM german_vocabulary v
        LEFT JOIN german_vocabulary_forms f ON f.vocabulary_id = v.id
        WHERE v.normalized_lemma = ? OR f.normalized_form = ?
        LIMIT 1
      `).bind(form, form).first();
      if (!row) return json(res, 200, { found:false });
      const [forms, examples, sources] = await Promise.all([
        req.env.DB.prepare('SELECT form, translation_fa, form_kind, tense, grammatical_person, grammar_case, article_type FROM german_vocabulary_forms WHERE vocabulary_id = ? ORDER BY form').bind(row.id).all(),
        req.env.DB.prepare(`
          SELECT e.german_text, e.translation_fa, e.section_ref, s.title AS source_title, s.source_key
          FROM german_vocabulary_examples e LEFT JOIN german_vocabulary_sources s ON s.id=e.source_id
          WHERE e.vocabulary_id = ? ORDER BY e.created_at DESC LIMIT 40
        `).bind(row.id).all(),
        req.env.DB.prepare(`
          SELECT s.title, s.source_key, l.section_ref FROM german_vocabulary_source_links l
          JOIN german_vocabulary_sources s ON s.id=l.source_id
          WHERE l.vocabulary_id = ? ORDER BY s.title
        `).bind(row.id).all()
      ]);
      return json(res, 200, { found:true, entry:{ ...row, conjugations:parseJsonObject(row.conjugations_json), adjectiveDeclensions:parseJsonObject(row.adjective_declensions_json), metadata:parseJsonObject(row.metadata_json), forms:forms.results || [], examples:examples.results || [], sources:sources.results || [] } });
    }

    if (path === '/vocabulary/resolve' && req.method === 'POST') {
      await requireSession(req, req.env.DB);
      const row = await upsertVocabularyEntry(req.env.DB, req.body?.entry || {}, req.body?.source || null);
      const form = String(req.body?.form || row.lemma).trim();
      if (form && normalizeGermanKey(form) !== row.normalized_lemma) {
        await req.env.DB.prepare(`
          INSERT INTO german_vocabulary_forms (normalized_form, form, translation_fa, vocabulary_id, form_kind)
          VALUES (?, ?, '', ?, 'observed')
          ON CONFLICT(normalized_form) DO UPDATE SET vocabulary_id=excluded.vocabulary_id, form=excluded.form
        `).bind(normalizeGermanKey(form), form, row.id).run();
      }
      return json(res, 200, { ok:true, entry:{ id:row.id, lemma:row.lemma, translationFa:row.translation_fa, partOfSpeech:row.part_of_speech, gender:row.gender, article:row.article, plural:row.plural, conjugations:parseJsonObject(row.conjugations_json), adjectiveDeclensions:parseJsonObject(row.adjective_declensions_json) } });
    }

    if (path === '/vocabulary/catalog' && req.method === 'POST') {
      await requireSession(req, req.env.DB);
      const catalogHash = String(req.body?.catalogHash || '').slice(0, 100);
      if (!catalogHash) throw fail('نسخهٔ فهرست واژگان مشخص نیست.');
      const currentHash = await readSetting(req.env.DB, 'german_vocabulary_catalog_hash');
      if (currentHash === catalogHash) return json(res, 200, { ok:true, processed:0, unchanged:true });
      const entries = Array.isArray(req.body?.entries) ? req.body.entries : [];
      if (entries.length > 1500) throw fail('تعداد واژه‌های ارسالی بیش از حد مجاز است.');
      let processed = 0;
      for (const entry of entries) {
        const catalog = entry?.metadata?.catalog || 'project-content';
        await upsertVocabularyEntry(req.env.DB, entry, { key:'legacy-lexicon:'+catalog, title:'واژه‌نامهٔ داخلی پروژه: '+catalog, type:'lexicon', section:catalog });
        processed++;
      }
      await writeSetting(req.env.DB, 'german_vocabulary_catalog_hash', catalogHash);
      return json(res, 200, { ok:true, processed, unchanged:false });
    }


    if (path === '/vocabulary/examples/bulk' && req.method === 'POST') {
      await requireSession(req, req.env.DB);
      const catalogHash = String(req.body?.catalogHash || '').slice(0, 100);
      if (!catalogHash) throw fail('نسخهٔ مثال‌های واژگان مشخص نیست.');
      const currentHash = await readSetting(req.env.DB, 'german_vocabulary_examples_hash');
      if (currentHash === catalogHash) return json(res, 200, { ok:true, processed:0, unchanged:true });
      const items = Array.isArray(req.body?.items) ? req.body.items : [];
      if (items.length > 2500) throw fail('تعداد مثال‌های ارسالی بیش از حد مجاز است.');
      const sourceCache = new Map(), statements = [];
      let matched = 0;
      for (const item of items) {
        const form = normalizeGermanKey(item?.form || '');
        const germanText = String(item?.germanText || '').trim().slice(0, 2000);
        if (!form || !germanText) continue;
        const word = await req.env.DB.prepare(`
          SELECT v.id FROM german_vocabulary v
          LEFT JOIN german_vocabulary_forms f ON f.vocabulary_id=v.id
          WHERE v.normalized_lemma=? OR f.normalized_form=? LIMIT 1
        `).bind(form, form).first();
        if (!word) continue;
        const sourceKey=String(item.sourceKey||'existing-project').slice(0,180);
        let sourceId=sourceCache.get(sourceKey);
        if (!sourceId) {
          sourceId='gvs_'+createHash('sha256').update(sourceKey).digest('hex').slice(0,20);
          sourceCache.set(sourceKey,sourceId);
          statements.push(req.env.DB.prepare(`
            INSERT INTO german_vocabulary_sources (id,source_key,title,source_type,metadata_json)
            VALUES (?,?,?,?, '{}')
            ON CONFLICT(source_key) DO UPDATE SET title=excluded.title
          `).bind(sourceId,sourceKey,String(item.sourceTitle||sourceKey).slice(0,180),'lesson'));
        }
        const section=String(item.section||'').slice(0,180);
        const exampleId='gve_'+createHash('sha256').update(word.id+'|'+sourceId+'|'+germanText+'|'+section).digest('hex').slice(0,24);
        statements.push(req.env.DB.prepare('INSERT OR IGNORE INTO german_vocabulary_source_links (vocabulary_id,source_id,section_ref) VALUES (?,?,?)').bind(word.id,sourceId,section));
        statements.push(req.env.DB.prepare(`
          INSERT OR IGNORE INTO german_vocabulary_examples (id,vocabulary_id,source_id,german_text,translation_fa,section_ref,created_at)
          VALUES (?,?,?,?,?,?,?)
        `).bind(exampleId,word.id,sourceId,germanText,String(item.translationFa||'').slice(0,2000),section,new Date().toISOString()));
        matched++;
      }
      for(let i=0;i<statements.length;i+=100) await req.env.DB.batch(statements.slice(i,i+100));
      await writeSetting(req.env.DB,'german_vocabulary_examples_hash',catalogHash);
      return json(res,200,{ok:true,processed:matched,unchanged:false});
    }

    if (path === '/vocabulary/progress' && req.method === 'POST') {
      const claims = await requireSession(req, req.env.DB);
      const userId = Number(claims.uid);
      if (!Number.isSafeInteger(userId) || userId <= 0) throw fail('پیشرفت واژگان فقط برای حساب زبان‌آموز ثبت می‌شود.', 403);
      const id = String(req.body?.vocabularyId || '');
      const status = ['new','learning','learned'].includes(req.body?.status) ? req.body.status : 'learning';
      const correct = Math.max(0, Math.min(1, Number(req.body?.correct) || 0));
      const wrong = Math.max(0, Math.min(1, Number(req.body?.wrong) || 0));
      const now = new Date().toISOString();
      const exists = await req.env.DB.prepare('SELECT id FROM german_vocabulary WHERE id = ?').bind(id).first();
      if (!exists) throw fail('واژه در کتابخانه مرکزی پیدا نشد.', 404);
      await req.env.DB.prepare(`
        INSERT INTO user_vocabulary_progress (user_id, vocabulary_id, status, correct_count, wrong_count, last_seen_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, vocabulary_id) DO UPDATE SET
          status=CASE WHEN user_vocabulary_progress.status='learned' OR excluded.status='learned' THEN 'learned' WHEN user_vocabulary_progress.status='learning' OR excluded.status='learning' THEN 'learning' ELSE 'new' END,
          correct_count=user_vocabulary_progress.correct_count + excluded.correct_count,
          wrong_count=user_vocabulary_progress.wrong_count + excluded.wrong_count,
          last_seen_at=excluded.last_seen_at, updated_at=excluded.updated_at
      `).bind(userId, id, status, correct, wrong, now, now).run();
      return json(res, 200, { ok:true });
    }

    if (path === '/vocabulary/progress' && req.method === 'GET') {
      const claims = await requireSession(req, req.env.DB);
      const userId = Number(claims.uid);
      const result = await req.env.DB.prepare(`
        SELECT p.vocabulary_id, p.status, p.correct_count, p.wrong_count, p.last_seen_at,
               v.lemma, v.translation_fa, v.part_of_speech
        FROM user_vocabulary_progress p JOIN german_vocabulary v ON v.id=p.vocabulary_id
        WHERE p.user_id = ? ORDER BY p.updated_at DESC LIMIT 1000
      `).bind(userId).all();
      return json(res, 200, { entries:result.results || [] });
    }

    if (path === '/auth/access-code-requests' && req.method === 'POST') {
      const mode = req.body?.mode === 'login' ? 'login' : 'register';
      let request;
      if (mode === 'register') {
        const { firstName, lastName } = req.body || {};
        if (!validName(firstName) || !validName(lastName)) throw fail('نام و نام خانوادگی الزامی است.');
        const first = firstName.trim(), last = lastName.trim();
        if (await req.env.DB.prepare('SELECT id FROM app_users WHERE lower(first_name)=lower(?) AND lower(last_name)=lower(?) LIMIT 1').bind(first, last).first()) throw fail('این نام و نام خانوادگی قبلاً ثبت شده است. برای ورود از شناسه و سریال استفاده کنید.', 409);
        request = { mode, firstName:first, lastName:last };
      } else {
        const { id, serial } = req.body || {};
        if (!/^\d+$/.test(String(id || '')) || !validSerial(serial)) throw fail('شناسه یا سریال نادرست است.', 401);
        const rows = await db(req.env.DB, `app_users?select=id,locked&id=eq.${Number(id)}&serial=eq.${encodeURIComponent(String(serial))}&limit=1`);
        if (!rows[0] || rows[0].locked) throw fail(rows[0]?.locked ? 'این حساب توسط مدیر مسدود شده است.' : 'شناسه یا سریال نادرست است.', 401);
        request = { mode, userId:Number(rows[0].id) };
      }
      const requestId = randomBytes(18).toString('hex');
      const code = String(randomBytes(4).readUInt32BE(0) % 1000000).padStart(6, '0');
      const record = { id:requestId, ...request, code, status:'pending', createdAt:new Date().toISOString() };
      const inserted = await req.env.DB.prepare(`
        INSERT INTO access_code_requests (id, mode, first_name, last_name, user_id, code, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        RETURNING id, status, created_at
      `).bind(requestId, record.mode, record.firstName || null, record.lastName || null, record.userId || null, record.code, record.status, record.createdAt).first();
      if (!inserted || inserted.id !== requestId) throw new Error('D1 did not confirm the verification request insert.');
      return json(res, 201, { requestId, saved: true, message:'درخواست کد تأیید در پایگاه داده ثبت شد و برای مدیر قابل مشاهده است.' });
    }

    if (path === '/auth/cancel-code' && req.method === 'POST') {
      const requestId = String(req.body?.requestId || '');
      if (!/^[a-f0-9]{36}$/.test(requestId)) throw fail('شناسه درخواست معتبر نیست.');
      const record = await getVerification(req.env.DB, requestId);
      if (!record) return json(res, 200, { ok:true, alreadyCancelled:true });
      if (!['register','login'].includes(record.mode)) throw fail('نوع درخواست معتبر نیست.', 400);
      await deleteVerification(req.env.DB, requestId);
      return json(res, 200, { ok:true });
    }

    if (path === '/auth/complete-verification' && req.method === 'POST') {
      const requestId = String(req.body?.requestId || '');
      const code = String(req.body?.code || '').trim();
      if (!/^[a-f0-9]{36}$/.test(requestId)) throw fail('درخواست تأیید معتبر نیست.');
      const record = await getVerification(req.env.DB, requestId);
      if (!record) throw fail('درخواست پیدا نشد یا قبلاً استفاده شده است.', 404);
      if (record.status !== 'approved' && (!/^\d{6}$/.test(code) || !constantTimeTextEquals(code, record.code))) throw fail('کد تأیید اشتباه است یا مدیر هنوز درخواست را تأیید نکرده است.', 401);
      let user;
      if (record.mode === 'register') {
        const demo = await getDemoConfig(req.env.DB);
        const initialState = { demoMode:demo.demoMode, demoOverrides:demo.demoOverrides, userCustomDemo:false };
        let created;
        for (let attempt=0; attempt<5; attempt++) {
          const serial = String(randomBytes(2).readUInt16BE(0) % 9000 + 1000);
          try {
            const rows = await db(req.env.DB, 'app_users', { method:'POST', body:JSON.stringify({ first_name:record.firstName, last_name:record.lastName, serial, role:'user', data:initialState }) });
            created = rows[0]; break;
          } catch(error) {
            if (error.dbCode === '23505' && /serial/i.test(error.dbMessage) && attempt < 4) continue;
            if (error.dbCode === '23505') throw fail('این نام قبلاً ثبت شده است.', 409);
            throw error;
          }
        }
        if (!created) throw new Error('Could not create user');
        user = created;
      } else {
        user = await getUser(req.env.DB, record.userId);
        if (!user || user.locked) throw fail('این حساب دیگر فعال نیست.', 401);
      }
      setSession(res, { role:'user', uid:user.id });
      await deleteVerification(req.env.DB, requestId);
      return json(res, 200, { user:userDto(user), state:user.data || {} });
    }

    if (path === '/auth/register' && req.method === 'POST') {
      throw fail('برای ثبت‌نام باید ابتدا درخواست کد تأیید ارسال شود.', 403);
      const { firstName, lastName } = req.body || {};
      if (!validName(firstName) || !validName(lastName)) throw fail('نام و نام خانوادگی الزامی است (حداکثر ۸۰ نویسه).');
      const first = firstName.trim();
      const last = lastName.trim();
      const demo = await getDemoConfig(req.env.DB);
      const initialState = { demoMode: demo.demoMode, demoOverrides: demo.demoOverrides, userCustomDemo: false };
      let created;
      for (let attempt = 0; attempt < 5; attempt++) {
        const serial = String(randomBytes(2).readUInt16BE(0) % 9000 + 1000);
        try {
          const rows = await db(req.env.DB, 'app_users', { method: 'POST', body: JSON.stringify({ first_name: first, last_name: last, serial, role: 'user', data: initialState }) });
          created = rows[0];
          break;
        } catch (error) {
          if (error.dbCode === '23505' && /serial/i.test(error.dbMessage) && attempt < 4) continue;
          if (error.dbCode === '23505') throw fail('این نام و نام خانوادگی یا سریال قبلاً ثبت شده است.', 409);
          throw error;
        }
      }
      if (!created) throw new Error('Could not create user');
      setSession(res, { role: 'user', uid: created.id });
      return json(res, 201, { user: userDto(created), state: created.data || {} });
    }

    if (path === '/auth/login' && req.method === 'POST') {
      throw fail('برای ورود با شناسه و سریال باید ابتدا درخواست کد تأیید ارسال شود.', 403);
      const { id, serial } = req.body || {};
      if (!/^\d+$/.test(String(id || '')) || !validSerial(serial)) throw fail('شناسه یا سریال نادرست است.', 401);
      const rows = await db(req.env.DB, `app_users?select=*&id=eq.${Number(id)}&serial=eq.${encodeURIComponent(String(serial))}&limit=1`);
      const user = rows[0];
      if (!user || user.locked) throw fail(user?.locked ? 'این حساب توسط مدیر مسدود شده است.' : 'شناسه یا سریال نادرست است.', 401);
      setSession(res, { role: 'user', uid: user.id });
      return json(res, 200, { user: userDto(user), state: user.data || {} });
    }

    if (path === '/auth/admin-id' && req.method === 'POST') {
      const { id, serial, password } = req.body || {};
      if (String(id) !== '1' || String(serial) !== '8168') throw fail('شناسه یا سریال مدیر نادرست است.', 401);
      // The new D1 database is intentionally empty; administrator access is verified by the secret password.
      if (typeof password !== 'string' || password.length < 1 || password.length > 256) throw fail('رمز مدیر را وارد کنید.', 401);
      const stored = await readSetting(req.env.DB, 'admin_password_hash') || process.env.ADMIN_PASSWORD_HASH;
      const valid = stored ? passwordMatches(password, stored) : constantTimeTextEquals(password, process.env.ADMIN_PASSWORD);
      if (!valid) throw fail('رمز مدیر اشتباه است.', 401);
      const adminState = await getAdminLearningState(req.env.DB);
      setSession(res, { role: 'admin', uid: 0 });
      return json(res, 200, { user: { id: -1, firstName: 'Administrator', lastName: '', role: 'admin' }, state: adminState });
    }

    if (path === '/auth/admin' && req.method === 'POST') {
      const password = req.body?.password;
      if (typeof password !== 'string' || password.length < 1 || password.length > 256) throw fail('رمز مدیر را وارد کنید.', 401);
      const stored = await readSetting(req.env.DB, 'admin_password_hash') || process.env.ADMIN_PASSWORD_HASH;
      const valid = stored ? passwordMatches(password, stored) : constantTimeTextEquals(password, process.env.ADMIN_PASSWORD);
      if (!valid) throw fail('رمز مدیر اشتباه است.', 401);
      const adminState = await getAdminLearningState(req.env.DB);
      setSession(res, { role: 'admin', uid: 0 });
      return json(res, 200, { user: { id: -1, firstName: 'Administrator', lastName: '', role: 'admin' }, state: adminState });
    }

    if (path === '/auth/logout' && req.method === 'POST') {
      clearSession(res);
      return json(res, 200, { ok: true });
    }

    if (path === '/auth/me' && req.method === 'GET') {
      const claims = getSession(req);
      if (!claims) return json(res, 200, { authenticated: false });
      if (claims.role === 'admin') {
        const adminState = await getAdminLearningState(req.env.DB);
        return json(res, 200, {
          authenticated: true,
          user: { id: -1, firstName: 'Administrator', lastName: '', role: 'admin' },
          state: adminState && typeof adminState === 'object' && !Array.isArray(adminState) ? adminState : {}
        });
      }
      const rows = await db(req.env.DB, `app_users?select=*&id=eq.${Number(claims.uid)}&limit=1`);
      const user = rows[0];
      if (!user || user.locked) { clearSession(res); return json(res, 200, { authenticated: false }); }
      return json(res, 200, { authenticated: true, user: userDto(user), state: user.data || {} });
    }

    if (path === '/state' && (req.method === 'GET' || req.method === 'PUT')) {
      const claims = await requireSession(req, req.env.DB);
      if (req.method === 'GET') {
        if (claims.role === 'admin') {
          return json(res, 200, { state: await getAdminLearningState(req.env.DB) });
        }
        const rows = await db(req.env.DB, `app_users?select=data&id=eq.${Number(claims.uid)}&limit=1`);
        return json(res, 200, { state: rows[0]?.data || {} });
      }
      const incoming = req.body?.state;
      if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) throw fail('ساختار اطلاعات ارسالی معتبر نیست.');
      if (claims.role === 'admin') {
        // Administrator has no app_users row (its public ID is -1).
        // Persist the administrator's complete learning state separately in D1.
        const adminState = {
          ...incoming,
          user: { ...(incoming.user || {}), id: -1, firstName: 'Administrator', lastName: '', role: 'admin' }
        };
        await writeSetting(req.env.DB, 'admin_learning_state', JSON.stringify(adminState));
        return json(res, 200, { ok: true, storage: 'd1', scope: 'admin', verified: true });
      }
      const targetId = Number(claims.uid);
      if (!Number.isSafeInteger(targetId) || targetId <= 0) throw fail('شناسه کاربر معتبر نیست.', 400);
      const rows = await db(req.env.DB, `app_users?select=id,first_name,last_name,serial&id=eq.${targetId}&limit=1`);
      if (!rows[0]) throw fail('کاربر موردنظر پیدا نشد.', 404);
      const data = { ...incoming, user: { ...(incoming.user || {}), id: rows[0].id, firstName: rows[0].first_name, lastName: rows[0].last_name, serial: String(rows[0].serial).trim() } };
      await db(req.env.DB, `app_users?id=eq.${targetId}`, { method: 'PATCH', body: JSON.stringify({ data }) });
      return json(res, 200, { ok: true, storage: 'd1', scope: 'user' });
    }

    if (path === '/settings/demo' && req.method === 'GET') {
      await requireSession(req, req.env.DB);
      return json(res, 200, { config: await getDemoConfig(req.env.DB) });
    }

    if (path === '/admin/settings/demo' && req.method === 'GET') {
      await requireSession(req, req.env.DB, true);
      return json(res, 200, { config: await getDemoConfig(req.env.DB) });
    }

    if (path === '/admin/settings/demo' && req.method === 'PUT') {
      await requireSession(req, req.env.DB, true);
      const config = safeDemoConfig(req.body?.config);
      await writeSetting(req.env.DB, 'global_demo_config', JSON.stringify(config));
      return json(res, 200, { ok: true, config });
    }

    if (path === '/admin/access-code-requests' && req.method === 'GET') {
      await requireSession(req, req.env.DB, true);
      // Read directly from the verification table. Keeping this query independent
      // of app_users ensures a pending registration is still visible even before
      // a user row exists (and avoids join/schema issues hiding every request).
      const result = await req.env.DB.prepare(`
        SELECT id, mode, first_name, last_name, user_id, code, status, created_at
        FROM access_code_requests
        ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC
        LIMIT 100
      `).all();
      const requests = (result.results || []).map(row => ({
        id: String(row.id || ''),
        mode: row.mode,
        firstName: row.first_name || '',
        lastName: row.last_name || '',
        first_name: row.first_name || '',
        last_name: row.last_name || '',
        userId: row.user_id ?? null,
        user_id: row.user_id ?? null,
        code: String(row.code || ''),
        status: row.status || 'pending',
        createdAt: row.created_at || '',
        created_at: row.created_at || ''
      }));
      return json(res, 200, {
        requests,
        total: requests.length,
        pendingCount: requests.filter(row => row.status === 'pending').length
      });
    }

    if (path.startsWith('/admin/access-code-requests/') && path.endsWith('/approve') && req.method === 'POST') {
      await requireSession(req, req.env.DB, true);
      const id = path.split('/').slice(-2)[0];
      if (!/^[a-f0-9]{36}$/.test(id)) throw fail('شناسه درخواست معتبر نیست.');
      const record = await getVerification(req.env.DB, id);
      if (!record) throw fail('درخواست پیدا نشد.', 404);
      await req.env.DB.prepare("UPDATE access_code_requests SET status='approved', approved_at=? WHERE id=?").bind(new Date().toISOString(), id).run();
      return json(res, 200, { ok:true });
    }

    if (path.startsWith('/admin/access-code-requests/') && req.method === 'DELETE') {
      await requireSession(req, req.env.DB, true);
      const id = path.split('/').pop();
      if (!/^[a-f0-9]{36}$/.test(id)) throw fail('شناسه درخواست معتبر نیست.');
      await deleteVerification(req.env.DB, id);
      return json(res, 200, { ok:true });
    }

    if (path === '/admin/users' && req.method === 'POST') {
      await requireSession(req, req.env.DB, true);
      const { firstName, lastName } = req.body || {};
      if (!validName(firstName) || !validName(lastName)) throw fail('نام و نام خانوادگی الزامی است (حداکثر ۸۰ نویسه).');
      const first = firstName.trim();
      const last = lastName.trim();
      const demo = await getDemoConfig(req.env.DB);
      const initialState = { demoMode: demo.demoMode, demoOverrides: demo.demoOverrides, userCustomDemo: false };
      let created;
      for (let attempt = 0; attempt < 5; attempt++) {
        const serial = String(randomBytes(2).readUInt16BE(0) % 9000 + 1000);
        try {
          const rows = await db(req.env.DB, 'app_users', { method: 'POST', body: JSON.stringify({ first_name: first, last_name: last, serial, role: 'user', data: initialState }) });
          created = rows[0];
          break;
        } catch (error) {
          if (error.dbCode === '23505' && /serial/i.test(error.dbMessage) && attempt < 4) continue;
          if (error.dbCode === '23505') throw fail('این نام و نام خانوادگی یا سریال قبلاً ثبت شده است.', 409);
          throw error;
        }
      }
      if (!created) throw new Error('Could not create user');
      return json(res, 201, { user: userDto(created) });
    }

    if (path === '/admin/users' && req.method === 'GET') {
      await requireSession(req, req.env.DB, true);
      const rows = await db(req.env.DB, 'app_users?select=id,serial,first_name,last_name,locked,data,updated_at&order=id.asc');
      return json(res, 200, { users: rows.map(user => {
        const grammarDone = Object.values(user.data?.grammarNotebookProgress || {}).reduce((sum, item) => sum + Object.values(item?.exerciseAnswers || {}).filter(Boolean).length, 0);
        const totalDone = (Number(user.data?.totalDone) || 0) + grammarDone;
        return { ...userDto(user), locked: !!user.locked, score: totalDone, totalDone, totalErrors: user.data?.totalErrors || 0, data: user.data || {}, updatedAt: user.updated_at };
      }) });
    }

    if (path.startsWith('/admin/users/') && req.method === 'PATCH') {
      await requireSession(req, req.env.DB, true);
      const oldId = Number(path.split('/').pop());
      if (!Number.isSafeInteger(oldId) || oldId <= 0) throw fail('شناسه کاربر نامعتبر است.');
      const { locked, serial, newId } = req.body || {};
      const patch = {};
      if (typeof locked === 'boolean') patch.locked = locked;
      if (serial !== undefined) {
        if (!validSerial(serial)) throw fail('سریال باید دقیقاً ۴ رقم باشد.');
        patch.serial = String(serial);
      }
      if (newId !== undefined) {
        if (!/^\d+$/.test(String(newId)) || !Number.isSafeInteger(Number(newId)) || Number(newId) <= 0) throw fail('شناسه جدید معتبر نیست.');
        const duplicate = await db(req.env.DB, `app_users?select=id&id=eq.${Number(newId)}&limit=1`);
        if (duplicate.length && Number(newId) !== oldId) throw fail('این شناسه قبلاً استفاده شده است.', 409);
        patch.id = Number(newId);
        const current = await db(req.env.DB, `app_users?select=data&id=eq.${oldId}&limit=1`);
        const data = current[0]?.data || {};
        if (data.user) data.user.id = Number(newId);
        if (serial) { data.user = data.user || {}; data.user.serial = String(serial); }
        patch.data = data;
      }
      if (!Object.keys(patch).length) throw fail('تغییری ارسال نشده است.');
      await db(req.env.DB, `app_users?id=eq.${oldId}`, { method: 'PATCH', body: JSON.stringify(patch) });
      return json(res, 200, { ok: true });
    }

    if (path.startsWith('/admin/users/') && req.method === 'DELETE') {
      await requireSession(req, req.env.DB, true);
      const id = Number(path.split('/').pop());
      if (!Number.isSafeInteger(id) || id <= 0) throw fail('شناسه کاربر نامعتبر است.');
      await db(req.env.DB, `app_users?id=eq.${id}`, { method: 'DELETE' });
      return json(res, 200, { ok: true });
    }

    if (path === '/security/verify-demo' && req.method === 'POST') {
      await requireSession(req, req.env.DB);
      const stored = await readSetting(req.env.DB, 'demo_password_hash') || process.env.DEMO_PASSWORD_HASH;
      if (!stored || !passwordMatches(req.body?.password || '', stored)) throw fail('رمز دمو اشتباه است یا هنوز توسط مدیر تنظیم نشده است.', 401);
      return json(res, 200, { ok: true });
    }

    if (path === '/security/verify-reset' && req.method === 'POST') {
      await requireSession(req, req.env.DB);
      const stored = await readSetting(req.env.DB, 'reset_password_hash') || process.env.RESET_PASSWORD_HASH;
      if (!stored || !passwordMatches(req.body?.password || '', stored)) throw fail('رمز بازنشانی اشتباه است یا هنوز توسط مدیر تنظیم نشده است.', 401);
      return json(res, 200, { ok: true });
    }

    if (path === '/admin/passwords' && req.method === 'POST') {
      await requireSession(req, req.env.DB, true);
      const config = req.body || {};
      for (const key of ['admin', 'demo', 'reset']) {
        if (config[key] === undefined || config[key] === '') continue;
        if (typeof config[key] !== 'string' || config[key].length < 8 || config[key].length > 256) throw fail('هر رمز جدید باید حداقل ۸ نویسه داشته باشد.');
        await writeSetting(req.env.DB, `${key}_password_hash`, hashPassword(config[key]));
      }
      return json(res, 200, { ok: true });
    }

    return json(res, 404, { error: 'مسیر API پیدا نشد.' });
  } catch (error) {
    const status = Number(error.status) || 500;
    if (status >= 500) console.error('API error:', error.message);
    return json(res, status, { error: status >= 500 ? 'خطای داخلی سرور یا پایگاه داده رخ داد.' : error.message });
  }
}
