// =====================================================================
// daily-sales  Edge Function  v2.1  (2026-10-16)  — 이메일 로그인 + 노쇼·참고항목(items)
// 크루즈 사업본부 일일매출 입력 앱 백엔드.
//   - 계정: daily_sales_users 테이블 (앱 전용, Supabase Auth/ERP 계정과 무관)
//   - 비밀번호: PBKDF2-SHA256 해시 저장. 세션: HMAC 서명 토큰(30일), 요청 body 의 `세션` 필드로 전달
//   - 커스텀 헤더 없음(Content-Type text/plain) → CORS 프리플라이트 없음 → file:// 동작
//   - DB : PostgREST 직접 fetch, DB_SERVICE_KEY 로 RLS 우회
//   - Secrets: DB_SERVICE_KEY(필수) · EDIT_SECRET(초기 관리자 생성 때만) · SESSION_SECRET(선택, 없으면 EDIT_SECRET 사용)
//             FORM_EDIT_DAYS(선택, '입력' 역할이 만질 수 있는 최근 일수, 기본 1 = 당일만)
//   - 배포 후 ⚠ "Verify JWT" 토글 반드시 끄기
// 역할: 입력 = 당일 입력·수정 + 전체 조회·엑셀 / 수정 = 모든 날짜 수정·삭제·태그·이력 / 관리 = 수정 + 사용자 관리
// =====================================================================

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const DB_KEY = Deno.env.get("DB_SERVICE_KEY") ?? Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const EDIT_SECRET = Deno.env.get("EDIT_SECRET") ?? "";
const SESSION_SECRET = Deno.env.get("SESSION_SECRET") ?? EDIT_SECRET;
const FORM_EDIT_DAYS = Number(Deno.env.get("FORM_EDIT_DAYS") ?? "1");
const SESSION_DAYS = 30;
const VERSION = "daily-sales v2.17";

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Headers": "content-type" };
type Role = "입력" | "수정" | "관리";
const ROLES = new Set(["입력", "수정", "관리"]);
type User = { id: number; email: string; name: string; role: Role; active: boolean; must_change_pw: boolean };

function json(body: unknown, status = 200) { return new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" } }); }
function bad(msg: string, status = 400) { return json({ ok: false, error: msg }, status); }

// ---------- PostgREST ----------
async function rest(path: string, init: RequestInit & { prefer?: string } = {}) {
  const headers: Record<string, string> = { apikey: DB_KEY, Authorization: `Bearer ${DB_KEY}`, "Content-Type": "application/json" };
  if (init.prefer) headers["Prefer"] = init.prefer;
  const r = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, { ...init, headers });
  const text = await r.text();
  let data: unknown = null; try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) throw new Error(`PostgREST ${r.status} ${path}: ${typeof data === "string" ? data : JSON.stringify(data)}`);
  return data;
}
async function restAll(path: string, order: string): Promise<any[]> {
  const out: any[] = []; const sep = path.includes("?") ? "&" : "?";
  for (let offset = 0; ; offset += 1000) {
    const chunk = (await rest(`${path}${sep}order=${order}&offset=${offset}&limit=1000`)) as any[];
    out.push(...chunk); if (chunk.length < 1000) break;
  }
  return out;
}

// ---------- 암호화 유틸 ----------
const te = new TextEncoder();
const b64u = (buf: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
async function pbkdf2(pw: string, salt: Uint8Array, iter: number) {
  const key = await crypto.subtle.importKey("raw", te.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256);
}
async function hashPw(pw: string) { const salt = crypto.getRandomValues(new Uint8Array(16)); const iter = 100000; return `pbkdf2$${iter}$${b64u(salt)}$${b64u(await pbkdf2(pw, salt, iter))}`; }
async function verifyPw(pw: string, stored: string) {
  const [alg, iterS, saltS, hashS] = (stored || "").split("$"); if (alg !== "pbkdf2") return false;
  const h = b64u(await pbkdf2(pw, unb64u(saltS), Number(iterS)));
  if (h.length !== hashS.length) return false; let diff = 0; for (let i = 0; i < h.length; i++) diff |= h.charCodeAt(i) ^ hashS.charCodeAt(i); return diff === 0;
}
async function hmac(data: string) { const k = await crypto.subtle.importKey("raw", te.encode(SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); return b64u(await crypto.subtle.sign("HMAC", k, te.encode(data))); }
async function makeToken(u: User) { const p = b64u(te.encode(JSON.stringify({ uid: u.id, exp: Date.now() + SESSION_DAYS * 86400000 }))); return `${p}.${await hmac(p)}`; }
// v2.12 비즈메카 갱신 버튼 전용 키: scope 'bk' — 예약자동갱신 작업만 허용, 180일
async function makeBkToken(u: User) { const p = b64u(te.encode(JSON.stringify({ uid: u.id, scope: "bk", exp: Date.now() + 180 * 86400000 }))); return `${p}.${await hmac(p)}`; }
async function readToken(tok: unknown): Promise<{ uid: number; scope?: string; exp?: number } | null> {
  if (typeof tok !== "string" || !tok.includes(".")) return null; const [p, sig] = tok.split(".");
  if (sig !== await hmac(p)) return null;
  try { const o = JSON.parse(new TextDecoder().decode(unb64u(p))); if (!o.uid || o.exp < Date.now()) return null; return o; } catch { return null; }
}
const pubUser = (u: any) => ({ id: u.id, email: u.email, name: u.name, role: u.role, active: u.active, must_change_pw: u.must_change_pw, last_login_at: u.last_login_at, created_at: u.created_at });

// ---------- 날짜 ----------
function todayKST(): string { return new Date(Date.now() + 9 * 3600 * 1000).toISOString().slice(0, 10); }
function isDate(s: unknown): s is string { return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s)); }
function daysAgo(d: string) { return Math.round((Date.parse(todayKST()) - Date.parse(d)) / 86400000); }
function inputCanTouch(d: string) { const a = daysAgo(d); return a >= 0 && a < FORM_EDIT_DAYS; }
const isEmail = (s: unknown) => typeof s === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);

// ---------- 일일매출 정규화 ----------
const VOY = [1, 2, 3, 4, 5]; const PAX_KEYS = ["adult", "disc", "free", "online"]; const STATUS_OK = new Set(["운항", "미운항", "결항"]);
const DAY_INT = ["etc_rev", "hyojeong_rev", "cvs_rev", "goods_rev", "extra_pax", "noshow_rev", "noshow_pax"];
const TAXFREE = ["cvs_taxfree", "goods_taxfree"]; // v2.14 소매 매출 중 면세분(하이포스 면세매출액) — 미전달 시 기존 값 유지
const ITEM_KINDS = new Set(["단체", "대관", "야간운항", "상품권", "온기세트"]); // v2.16 온기세트 = 겨울 승선권 옵션(항차 매출 포함, 별도 집계)
function toInt(v: unknown, name: string): number {
  if (v === null || v === undefined || v === "") return 0;
  const n = typeof v === "number" ? v : Number(String(v).replace(/,/g, ""));
  if (!Number.isFinite(n) || !Number.isInteger(n)) throw new Error(`${name}: 정수가 아님 (${v})`);
  if (n < 0) throw new Error(`${name}: 음수 불가`); return n;
}
function normalizeDaily(input: any, by: string): Record<string, unknown> {
  if (!input || typeof input !== "object") throw new Error("행 데이터 없음");
  if (!isDate(input.sales_date)) throw new Error("sales_date 형식 오류 (YYYY-MM-DD)");
  const row: Record<string, unknown> = { sales_date: input.sales_date };
  for (const v of VOY) {
    for (const k of PAX_KEYS) row[`v${v}_${k}`] = toInt(input[`v${v}_${k}`], `v${v}_${k}`);
    row[`v${v}_rev`] = toInt(input[`v${v}_rev`], `v${v}_rev`);
    const st = input[`v${v}_status`] ?? "운항"; if (!STATUS_OK.has(st)) throw new Error(`v${v}_status 값 오류 (${st})`);
    row[`v${v}_status`] = st; row[`v${v}_note`] = input[`v${v}_note`] ? String(input[`v${v}_note`]).slice(0, 200) : null;
    row[`v${v}_product`] = input[`v${v}_product`] ? String(input[`v${v}_product`]).trim().slice(0, 40) || null : null; // v2.7 상품명 (null = 규칙 자동)
    row[`v${v}_time`] = input[`v${v}_time`] ? String(input[`v${v}_time`]).trim().slice(0, 10) || null : null;
  }
  for (const k of DAY_INT) row[k] = toInt(input[k], k);
  for (const k of TAXFREE) if (input[k] !== undefined) row[k] = toInt(input[k], k);
  if (row.cvs_taxfree !== undefined && (row.cvs_taxfree as number) > (row.cvs_rev as number)) throw new Error("선내 편의점 면세분이 편의점 매출보다 큽니다.");
  if (row.goods_taxfree !== undefined && (row.goods_taxfree as number) > (row.goods_rev as number)) throw new Error("MD 면세분이 MD 매출보다 큽니다.");
  row["pos_pax"] = input.pos_pax === null || input.pos_pax === undefined || input.pos_pax === "" ? null : toInt(input.pos_pax, "pos_pax");
  row["extra_pax_note"] = input.extra_pax_note ? String(input.extra_pax_note).slice(0, 300) : null;
  row["memo"] = input.memo ? String(input.memo).slice(0, 2000) : null;
  row["etc_note"] = input.etc_note ? String(input.etc_note).slice(0, 300) : null;
  // 참고 항목 (단체/대관/야간운항/상품권) — 합계 미가산
  const items = Array.isArray(input.items) ? input.items : [];
  if (items.length > 50) throw new Error("참고 항목은 50건 이내");
  row["items"] = items.map((it: any, i: number) => {
    if (!it || !ITEM_KINDS.has(it.kind)) throw new Error(`items[${i}].kind 값 오류`);
    const name = it.name ? String(it.name).trim().slice(0, 100) : "";
    const amount = toInt(it.amount, `items[${i}].amount`), qty = toInt(it.qty, `items[${i}].qty`);
    return { kind: it.kind, name, amount, qty };
  }).filter((it: any) => it.name || it.amount || it.qty);
  // 추가 항차 (1~5항차 외) — 인원·매출은 항차 합계에 포함
  const ex = Array.isArray(input.extra_voyages) ? input.extra_voyages : [];
  if (ex.length > 10) throw new Error("추가 항차는 10개 이내");
  row["extra_voyages"] = ex.map((e: any, i: number) => {
    const name = String(e?.name ?? "").trim().slice(0, 40); if (!name) throw new Error(`추가 항차 ${i + 1}: 항차명이 비어 있음`);
    const st = e.status ?? "운항"; if (!STATUS_OK.has(st)) throw new Error(`추가 항차 ${name}: 상태값 오류`);
    const o: Record<string, unknown> = { name, time: e.time ? String(e.time).trim().slice(0, 10) : "", product: e.product ? String(e.product).trim().slice(0, 40) : "", status: st, note: e.note ? String(e.note).slice(0, 200) : null, rev: toInt(e.rev, `${name}.rev`) };
    for (const k of PAX_KEYS) o[k] = toInt(e[k], `${name}.${k}`);
    return o;
  });
  // v2.10 기상정보 — 미전달 시 컬럼을 건드리지 않음(기존 값 유지)
  if (input.weather !== undefined) row["weather"] = normWeather(input.weather);
  row["updated_by"] = by; row["device_id"] = input.device_id ? String(input.device_id).slice(0, 64) : null;
  return row;
}
function normWeather(w: any): Record<string, unknown> | null {
  if (!w || typeof w !== "object") return null;
  const num = (v: unknown) => { const n = Number(v); return v === null || v === undefined || v === "" || !Number.isFinite(n) || Math.abs(n) > 80 ? null : Math.round(n * 10) / 10; };
  const code = Number.isInteger(Number(w.code)) && Number(w.code) >= 0 && Number(w.code) <= 99 ? Number(w.code) : null;
  return { tmin: num(w.tmin), tmax: num(w.tmax), feel_min: num(w.feel_min), feel_max: num(w.feel_max), code, text: String(w.text ?? "").slice(0, 20), loc: String(w.loc ?? "").slice(0, 30), src: String(w.src ?? "").slice(0, 20), final: w.final === true, fetched_at: String(w.fetched_at ?? "").slice(0, 40) };
}

// ---------- 비즈메카 예약 제목 파서 (v2.13) ----------
// "[크루즈N항차] 홍익관광 23명" / "[해돋이크루즈] 온라인 103명(32팀) / 오프라인 6명(2팀)" / "[크루즈2항차] 개인 5명"
// 머리말에 "크루즈"가 있는 일정만. 본문을 '/'로 나눠 각 구간의 "이름 N명"을 읽음. 온라인→online, 오프라인·개인·현장→offline, 그 밖(단체명)→group
type BkSeg = { cat: "online" | "offline" | "group"; name: string; n: number };
function parseBk(title: string): { voyage: number | null; segs: BkSeg[] } | null {
  const m = String(title ?? "").trim().match(/^\[([^\]]*)\]\s*(.*)$/); if (!m || !/크루즈/.test(m[1])) return null;
  const v = (m[1].match(/(\d+)\s*항차/) || [])[1]; const segs: BkSeg[] = [];
  for (const s of m[2].split("/")) {
    const mm = s.trim().match(/^(.*?)\s*(\d[\d,]*)\s*명/); if (!mm) continue;
    const name = mm[1].trim().replace(/[\(（].*$/, "").trim() || "개인"; const n = Math.min(99999, Number(mm[2].replace(/,/g, "")));
    const cat: BkSeg["cat"] = /온라인/.test(name) ? "online" : /오프라인|개인|현장/.test(name) ? "offline" : "group";
    segs.push({ cat, name, n });
  }
  return { voyage: v ? Number(v) : null, segs };
}
const kstDate = (ms: number) => new Date(ms + 9 * 3600 * 1000).toISOString().slice(0, 16).replace("T", " ");

// ---------- 핸들러 ----------
export async function handle(req: Request): Promise<Response> {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return bad("POST only", 405);
  if (!SUPABASE_URL || !DB_KEY) return bad("서버 설정 오류: DB 키 없음", 500);
  if (!SESSION_SECRET) return bad("서버 설정 오류: SESSION_SECRET/EDIT_SECRET 없음", 500);
  let body: any; try { body = JSON.parse(await req.text()); } catch { return bad("JSON 파싱 실패"); }
  const op = String(body?.작업 ?? "");
  const k = new URL(req.url).searchParams.get("k") ?? "";

  try {
    // ---- 인증 불필요 ----
    if (op === "진단") {
      const users = (await rest("daily_sales_users?select=id&limit=1")) as any[];
      return json({ ok: true, version: VERSION, today: todayKST(), formEditDays: FORM_EDIT_DAYS, setupNeeded: users.length === 0 });
    }
    if (op === "초기설정") {
      const users = (await rest("daily_sales_users?select=id&limit=1")) as any[];
      if (users.length) return bad("이미 관리자 계정이 있습니다.", 403);
      if (!EDIT_SECRET || k !== EDIT_SECRET) return bad("수정키가 일치하지 않습니다.", 401);
      const { email, name, password } = body; if (!isEmail(email) || !name || String(password ?? "").length < 6) return bad("이메일·이름·비밀번호(6자 이상) 확인");
      const ins = await rest("daily_sales_users", { method: "POST", body: JSON.stringify([{ email: String(email).toLowerCase().trim(), name: String(name).trim().slice(0, 50), role: "관리", pw_hash: await hashPw(String(password)), must_change_pw: false }]), prefer: "return=representation" });
      const u = (ins as any[])[0]; return json({ ok: true, token: await makeToken(u), user: pubUser(u) });
    }
    if (op === "로그인") {
      const email = String(body.email ?? "").toLowerCase().trim(); const pw = String(body.password ?? "");
      if (!isEmail(email) || !pw) return bad("이메일과 비밀번호를 입력하세요.");
      const rows = (await rest(`daily_sales_users?email=eq.${encodeURIComponent(email)}`)) as any[];
      const u = rows[0];
      if (!u || !(await verifyPw(pw, u.pw_hash))) return json({ ok: false, error: "이메일 또는 비밀번호가 맞지 않습니다." }, 401);
      if (!u.active) return json({ ok: false, error: "비활성화된 계정입니다. 관리자에게 문의하세요." }, 403);
      await rest(`daily_sales_users?id=eq.${u.id}`, { method: "PATCH", body: JSON.stringify({ last_login_at: new Date().toISOString() }) });
      return json({ ok: true, token: await makeToken(u), user: pubUser(u), formEditDays: FORM_EDIT_DAYS, version: VERSION });
    }

    // ---- 세션 필요 ----
    const tok = await readToken(body.세션);
    if (!tok) return json({ ok: false, error: "로그인이 필요합니다.", login: true }, 401);
    if (tok.scope === "bk" && op !== "예약자동갱신") return bad("갱신 버튼 전용 키로는 이 작업을 할 수 없습니다.", 403);
    const urows = (await rest(`daily_sales_users?id=eq.${tok.uid}`)) as any[]; const me: User = urows[0];
    if (!me || !me.active) return json({ ok: false, error: "계정이 없거나 비활성화되었습니다.", login: true }, 401);
    const role: Role = me.role; const canEdit = role === "수정" || role === "관리"; const isAdmin = role === "관리";
    const canTouch = (d: string) => canEdit || inputCanTouch(d);
    const noEdit = () => bad("이 작업은 '수정' 이상 권한이 필요합니다.", 403);
    const meOut = { user: pubUser(me), formEditDays: FORM_EDIT_DAYS };

    switch (op) {
      case "내정보": return json({ ok: true, ...meOut, version: VERSION, today: todayKST() });

      case "비밀번호변경": {
        const { current, next } = body; if (String(next ?? "").length < 6) return bad("새 비밀번호는 6자 이상");
        if (!(await verifyPw(String(current ?? ""), (await rest(`daily_sales_users?id=eq.${me.id}&select=pw_hash`) as any[])[0].pw_hash))) return bad("현재 비밀번호가 맞지 않습니다.", 403);
        await rest(`daily_sales_users?id=eq.${me.id}`, { method: "PATCH", body: JSON.stringify({ pw_hash: await hashPw(String(next)), must_change_pw: false, updated_at: new Date().toISOString() }) });
        return json({ ok: true });
      }

      // ---- 앱 설정 (운항 스케줄·공휴일) ----
      case "설정조회": {
        const rows = (await rest("daily_sales_config?select=key,value,updated_at,updated_by")) as any[];
        const cfg: Record<string, unknown> = {}; rows.forEach((r) => cfg[r.key] = r.value);
        return json({ ok: true, ...meOut, config: cfg });
      }
      case "설정저장": {
        if (!isAdmin) return bad("관리자만 가능합니다.", 403);
        const key = String(body.key ?? ""); const value = body.value;
        if (key === "holidays") {
          if (!Array.isArray(value) || value.some((d: unknown) => !isDate(d))) return bad("holidays: YYYY-MM-DD 배열이어야 합니다.");
          if (value.length > 200) return bad("공휴일은 200개 이내");
        } else if (key === "schedule") {
          if (!value || typeof value !== "object" || !value.months || typeof value.months !== "object") return bad("schedule 형식 오류");
          const cap = Number(value.cap ?? 250); if (!Number.isInteger(cap) || cap <= 0 || cap > 10000) return bad("정원(cap) 값 오류");
          for (const [m, mc] of Object.entries<any>(value.months)) {
            if (!/^\d{4}-\d{2}$/.test(m) || !mc || !Array.isArray(mc.wd) || mc.wd.length !== 7 || !Array.isArray(mc.hol)) return bad(`schedule.months.${m} 형식 오류`);
            const okList = (a: unknown[]) => a.every((v) => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 5);
            if (!mc.wd.every((a: unknown) => Array.isArray(a) && okList(a)) || !okList(mc.hol)) return bad(`schedule.months.${m} 항차 값 오류(1~5)`);
          }
          if (value.days !== undefined) { // v2.15 특정 날짜 예외: {"2027-01-01": []}
            if (!value.days || typeof value.days !== "object") return bad("schedule.days 형식 오류");
            for (const [d, a] of Object.entries<any>(value.days)) if (!isDate(d) || !Array.isArray(a) || !a.every((v) => Number.isInteger(v) && v >= 1 && v <= 5)) return bad(`schedule.days.${d} 형식 오류`);
            if (Object.keys(value.days).length > 400) return bad("schedule.days 는 400일 이내");
          }
          if (value.special !== undefined) { // v2.17 특별운항일 항차 목록: {"2027-01-01":[{name,time,product}]}
            if (!value.special || typeof value.special !== "object") return bad("schedule.special 형식 오류");
            for (const [d, a] of Object.entries<any>(value.special)) if (!isDate(d) || !Array.isArray(a) || a.length > 10 || !a.every((e) => e && typeof e === "object" && String(e.name ?? "").length <= 40 && String(e.time ?? "").length <= 10 && String(e.product ?? "").length <= 40)) return bad(`schedule.special.${d} 형식 오류`);
          }
        } else if (key === "products") { // v2.7 항차별 상품·시간 규칙 {base:{1..5:{name,time}}, wd:{0..6:{v:{name,time}}}, hol:{v:{name,time}}}
          if (!value || typeof value !== "object" || !value.base || typeof value.base !== "object") return bad("products 형식 오류");
          const okCell = (c: any) => c && typeof c === "object" && typeof (c.name ?? "") === "string" && (c.name ?? "").length <= 40 && typeof (c.time ?? "") === "string" && (c.time ?? "").length <= 10;
          const okMap = (m: any) => m && typeof m === "object" && Object.entries<any>(m).every(([v, c]) => /^[1-5]$/.test(v) && okCell(c));
          if (!okMap(value.base)) return bad("products.base 형식 오류");
          if (value.wd && (typeof value.wd !== "object" || !Object.entries<any>(value.wd).every(([d, m]) => /^[0-6]$/.test(d) && okMap(m)))) return bad("products.wd 형식 오류");
          if (value.hol && !okMap(value.hol)) return bad("products.hol 형식 오류");
          if (value.from && (typeof value.from !== "object" || !Object.entries<any>(value.from).every(([ym, m]) => /^\d{4}-(0[1-9]|1[0-2])$/.test(ym) && okMap(m)))) return bad("products.from 형식 오류"); // 적용 시작월부터 변경
        } else return bad("key 는 schedule, holidays 또는 products");
        await rest("daily_sales_config?on_conflict=key", { method: "POST", body: JSON.stringify([{ key, value, updated_at: new Date().toISOString(), updated_by: me.name }]), prefer: "resolution=merge-duplicates" });
        return json({ ok: true });
      }

      // ---- 사용자 관리 (관리) ----
      case "사용자목록": { if (!isAdmin) return bad("관리자만 가능합니다.", 403); const list = await restAll("daily_sales_users?select=id,email,name,role,active,must_change_pw,last_login_at,created_at", "id.asc"); return json({ ok: true, users: list.map(pubUser) }); }
      case "사용자저장": {
        if (!isAdmin) return bad("관리자만 가능합니다.", 403);
        const { id, email, name, role: r, active, password } = body;
        if (!isEmail(email)) return bad("이메일 형식 오류"); if (!name) return bad("이름 필요"); if (!ROLES.has(r)) return bad("권한 값 오류");
        const payload: Record<string, unknown> = { email: String(email).toLowerCase().trim(), name: String(name).trim().slice(0, 50), role: r, active: active !== false, updated_at: new Date().toISOString() };
        if (password !== undefined && password !== null && password !== "") { if (String(password).length < 6) return bad("비밀번호는 6자 이상"); payload.pw_hash = await hashPw(String(password)); payload.must_change_pw = true; }
        if (id) {
          if (Number(id) === me.id && (r !== "관리" || active === false)) return bad("본인 계정의 권한·활성 상태는 바꿀 수 없습니다.");
          const up = await rest(`daily_sales_users?id=eq.${Number(id)}`, { method: "PATCH", body: JSON.stringify(payload), prefer: "return=representation" });
          if (!(up as any[]).length) return bad("사용자 없음", 404); return json({ ok: true, user: pubUser((up as any[])[0]) });
        }
        if (!payload.pw_hash) return bad("새 사용자는 초기 비밀번호가 필요합니다.");
        const dup = (await rest(`daily_sales_users?email=eq.${encodeURIComponent(payload.email as string)}&select=id`)) as any[]; if (dup.length) return bad("이미 등록된 이메일입니다.");
        const ins = await rest("daily_sales_users", { method: "POST", body: JSON.stringify([payload]), prefer: "return=representation" });
        return json({ ok: true, user: pubUser((ins as any[])[0]) });
      }
      case "사용자삭제": {
        if (!isAdmin) return bad("관리자만 가능합니다.", 403); const id = Number(body.id);
        if (id === me.id) return bad("본인 계정은 삭제할 수 없습니다.");
        const del = await rest(`daily_sales_users?id=eq.${id}`, { method: "DELETE", prefer: "return=representation" }); return json({ ok: true, deleted: (del as any[]).length });
      }

      // ---- 일일매출 ----
      case "일일조회": {
        const { from, to } = body; if (!isDate(from) || !isDate(to) || from > to) return bad("from/to 형식 오류");
        if ((Date.parse(to) - Date.parse(from)) / 86400000 > 400) return bad("조회 기간은 400일 이내");
        const rows = await restAll(`daily_sales?sales_date=gte.${from}&sales_date=lte.${to}`, "sales_date.asc");
        const worklog = await restAll(`daily_worklog?sales_date=gte.${from}&sales_date=lte.${to}`, "sales_date.asc,seq.asc,id.asc");
        let voyagelog: any[] = [];
        try { voyagelog = await restAll(`daily_voyage_log?sales_date=gte.${from}&sales_date=lte.${to}`, "sales_date.asc"); } catch { /* 87번 SQL 미실행 시 빈 배열 */ }
        return json({ ok: true, ...meOut, rows, worklog, voyagelog });
      }
      case "항차일지저장": { // v2.6 — 날짜별 항차 운항 일지(직원·고객반응·비고), 날짜당 1행 upsert
        const { sales_date, entries, author, device_id } = body;
        if (!isDate(sales_date)) return bad("sales_date 형식 오류");
        if (!canTouch(sales_date)) return bad(`'입력' 권한은 ${FORM_EDIT_DAYS === 1 ? "당일" : `최근 ${FORM_EDIT_DAYS}일`} 항차일지만 기록·수정할 수 있습니다.`, 403);
        if (!Array.isArray(entries) || entries.length > 20) return bad("entries 형식 오류(최대 20)");
        const ents = entries.map((e: any) => ({
          key: String(e?.key ?? "").slice(0, 60), name: String(e?.name ?? "").trim().slice(0, 40),
          staff_count: Math.max(0, Math.min(99, Math.trunc(Number(e?.staff_count) || 0))),
          staff: String(e?.staff ?? "").trim().slice(0, 200), reaction: String(e?.reaction ?? "").trim().slice(0, 2000), note: String(e?.note ?? "").trim().slice(0, 500),
        })).filter((e: any) => e.key && e.name);
        const by = String(author ?? "").trim().slice(0, 40) || me.name;
        if (!body.force && body.base_updated_at !== undefined) {
          const cur = (await rest(`daily_voyage_log?sales_date=eq.${sales_date}&select=*`)) as any[];
          const curTs = cur.length ? String(cur[0].updated_at) : null; const base = body.base_updated_at === null ? null : String(body.base_updated_at);
          const same = (curTs === null && base === null) || (curTs !== null && base !== null && Date.parse(curTs) === Date.parse(base));
          if (!same) return json({ ok: false, conflict: true, error: "다른 사용자가 먼저 저장한 항차일지가 있습니다.", current: cur[0] ?? null }, 409);
        }
        const payload = { sales_date, entries: ents, updated_by: by, device_id: device_id ? String(device_id).slice(0, 64) : null, updated_at: new Date().toISOString() };
        const up = await rest("daily_voyage_log?on_conflict=sales_date", { method: "POST", body: JSON.stringify([payload]), prefer: "resolution=merge-duplicates,return=representation" });
        return json({ ok: true, item: (up as any[])[0] });
      }
      // ---- 예약·탑승 현황 (v2.11) — 주 단위 예약 인원, 전주 일요일 기준 ----
      case "예약조회": {
        const { from, to } = body; if (!isDate(from) || !isDate(to) || from > to) return bad("from/to 형식 오류");
        let rows: any[] = [];
        try { rows = await restAll(`daily_booking?week_start=gte.${from}&week_start=lte.${to}`, "week_start.asc"); } catch { /* 91번 SQL 미실행 */ }
        return json({ ok: true, rows });
      }
      case "예약저장": {
        const { week_start, days, notes, device_id } = body;
        if (!isDate(week_start)) return bad("week_start 형식 오류");
        const ws = new Date(week_start + "T00:00:00Z"); if (ws.getUTCDay() !== 1) return bad("week_start 는 월요일이어야 합니다.");
        const asOf = new Date(ws.getTime() - 86400000).toISOString().slice(0, 10);
        const CATS = ["online", "offline", "group"]; const dOut: Record<string, any> = {};
        if (days && typeof days === "object") for (const [d, v] of Object.entries(days as Record<string, any>)) {
          if (!isDate(d) || d < week_start || (Date.parse(d) - ws.getTime()) / 86400000 > 6) continue;
          const o: Record<string, number | null> = {}; let any = false;
          for (const c of CATS) { const n = (v as any)?.[c]; if (n === null || n === undefined || n === "") { o[c] = null; } else { const k = Math.max(0, Math.min(99999, Math.trunc(Number(n) || 0))); o[c] = k; any = true; } }
          if (any) dOut[d] = o;
        }
        const nOut: Record<string, string> = {}; for (const c of CATS) nOut[c] = String((notes as any)?.[c] ?? "").trim().slice(0, 300);
        let cur: any[] = []; try { cur = (await rest(`daily_booking?week_start=eq.${week_start}&select=*`)) as any[]; } catch { return bad("예약 표(daily_booking)가 없습니다. 91번 SQL을 먼저 실행하세요."); }
        if (!body.force && body.base_updated_at !== undefined) {
          const curTs = cur.length ? String(cur[0].updated_at) : null; const base = body.base_updated_at === null ? null : String(body.base_updated_at);
          const same = (curTs === null && base === null) || (curTs !== null && base !== null && Date.parse(curTs) === Date.parse(base));
          if (!same) return json({ ok: false, conflict: true, error: "다른 사용자가 먼저 저장한 예약현황이 있습니다.", current: cur[0] ?? null }, 409);
        }
        const now = new Date().toISOString();
        const payload = { week_start, as_of: asOf, days: dOut, notes: nOut, entered_at: cur.length && cur[0].entered_at ? cur[0].entered_at : now, updated_by: me.name, device_id: device_id ? String(device_id).slice(0, 64) : null, updated_at: now };
        const up = await rest("daily_booking?on_conflict=week_start", { method: "POST", body: JSON.stringify([payload]), prefer: "resolution=merge-duplicates,return=representation" });
        return json({ ok: true, item: (up as any[])[0] });
      }
      case "갱신키발급": { // v2.12 — 비즈메카 즐겨찾기 버튼에 넣을 전용 키
        if (!canEdit) return noEdit();
        return json({ ok: true, key: await makeBkToken(me), exp: new Date(Date.now() + 180 * 86400000).toISOString().slice(0, 10) });
      }
      case "예약자동갱신": { // v2.12/v2.13 — 비즈메카 일정 → ① daily_booking(주별 일자 예약, 전주 일요일 23:59 등록분) ② booking_snapshot(조회 시점 전체 예약)
        const weeks = Array.isArray(body.weeks) ? body.weeks.slice(0, 12) : [];
        if (!weeks.length) return bad("weeks 없음");
        const snapAsOf = isDate(body.as_of) ? String(body.as_of) : todayKST();
        const out: any[] = []; const now = new Date().toISOString();
        for (const w of weeks) {
          const ws0 = String(w?.week_start ?? ""); if (!isDate(ws0)) return bad("week_start 형식 오류");
          const wsD = new Date(ws0 + "T00:00:00Z"); if (wsD.getUTCDay() !== 1) return bad("week_start 는 월요일이어야 합니다.");
          const asOf = new Date(wsD.getTime() - 86400000).toISOString().slice(0, 10);
          const cutoff = Date.parse(asOf + "T23:59:59.999+09:00");
          const dates: string[] = []; for (let i = 0; i < 7; i++) dates.push(new Date(wsD.getTime() + i * 86400000).toISOString().slice(0, 10));
          const days: Record<string, any> = {}; dates.forEach((d) => days[d] = { online: 0, offline: 0, group: 0 });
          const lines: Record<string, string[]> = { online: [], offline: [], group: [] }; const late: string[] = []; const skip: string[] = []; const seen = new Set<string>();
          const snap = { online: 0, offline: 0, grp: 0 }; const items: any[] = [];
          const evs = Array.isArray(w.events) ? w.events.slice(0, 400) : [];
          for (const e of evs) {
            const d = String(e?.date ?? "").slice(0, 10); const t = String(e?.title ?? "").trim().slice(0, 200); const reg = Number(e?.reg); const upd = Number(e?.upd);
            if (!days[d]) continue; const p = parseBk(t); if (!p) continue;
            const key = String(e?.id ?? "") || d + "|" + t; if (seen.has(key)) continue; seen.add(key);
            const md = `${Number(d.slice(5, 7))}/${Number(d.slice(8, 10))}`;
            if (!p.segs.length) { skip.push(`${md} ${t}`); continue; }
            // ② 스냅샷(조회 시점 그대로)
            for (const sg of p.segs) snap[sg.cat === "group" ? "grp" : sg.cat] += sg.n;
            items.push({ id: key, date: d, voyage: p.voyage, title: t, segs: p.segs, reg: Number.isFinite(reg) && reg > 0 ? kstDate(reg) : null, upd: Number.isFinite(upd) && upd > 0 ? kstDate(upd) : null });
            // ① 주별 일자 예약(전주 일요일 등록분만)
            if (!Number.isFinite(reg) || reg <= 0) { skip.push(`${md} ${t} (등록일 없음)`); continue; }
            if (reg > cutoff) { late.push(`${md} ${t}`); continue; }
            for (const sg of p.segs) { days[d][sg.cat] += sg.n; const vv = p.voyage ? `${p.voyage}항차 ` : ""; lines[sg.cat].push(sg.cat === "group" ? `${md} ${vv}${sg.name} ${sg.n}명` : `${md} ${vv}${sg.n}명`); }
          }
          const head = `비즈메카(${Number(asOf.slice(5, 7))}/${Number(asOf.slice(8, 10))} 기준)`;
          const notes: Record<string, string> = {};
          for (const c of ["online", "offline", "group"]) notes[c] = lines[c].length ? `${head}: ${lines[c].join(", ")}`.slice(0, 300) : "";
          let cur: any[] = []; try { cur = (await rest(`daily_booking?week_start=eq.${ws0}&select=entered_at`)) as any[]; } catch { return bad("예약 표(daily_booking)가 없습니다. 91번 SQL을 먼저 실행하세요."); }
          const payload = { week_start: ws0, as_of: asOf, days, notes, entered_at: cur.length && cur[0].entered_at ? cur[0].entered_at : now, updated_by: `비즈메카 갱신(${me.name})`, device_id: null, updated_at: now };
          await rest("daily_booking?on_conflict=week_start", { method: "POST", body: JSON.stringify([payload]), prefer: "resolution=merge-duplicates,return=representation" });
          try { await rest("booking_snapshot?on_conflict=as_of,week_start", { method: "POST", body: JSON.stringify([{ as_of: snapAsOf, week_start: ws0, ...snap, items, source: `비즈메카 갱신(${me.name})`, taken_at: now }]), prefer: "resolution=merge-duplicates" }); }
          catch (e) { return bad("스냅샷 표(booking_snapshot)가 없습니다. 92번 SQL을 먼저 실행하세요. " + String((e as Error).message).slice(0, 80)); }
          const tot = { online: 0, offline: 0, group: 0 } as Record<string, number>; dates.forEach((d) => { for (const c in tot) tot[c] += days[d][c]; });
          out.push({ week_start: ws0, as_of: asOf, total: tot, snapshot: snap, counted: lines.online.length + lines.offline.length + lines.group.length, late, skip });
        }
        return json({ ok: true, as_of: snapAsOf, weeks: out });
      }
      case "예약스냅샷조회": { // v2.13 — 기준일(as_of) 목록으로 조회. body.as_of: ["2026-12-13","2026-12-20"] 또는 from/to
        let q = "booking_snapshot?select=*";
        if (Array.isArray(body.as_of) && body.as_of.length) { const list = body.as_of.filter(isDate).slice(0, 10); if (!list.length) return bad("as_of 형식 오류"); q += `&as_of=in.(${list.join(",")})`; }
        else { const { from, to } = body; if (!isDate(from) || !isDate(to) || from > to) return bad("from/to 형식 오류"); q += `&as_of=gte.${from}&as_of=lte.${to}`; }
        let rows: any[] = []; try { rows = await restAll(q, "as_of.asc,week_start.asc"); } catch { /* 92번 SQL 미실행 */ }
        return json({ ok: true, rows });
      }
      case "예약스냅샷저장": { // v2.13 — 양식 값 등 수동 입력(수정 권한). rows: [{as_of, week_start, online, offline, grp, source}]
        if (!canEdit) return noEdit(); const rows = Array.isArray(body.rows) ? body.rows.slice(0, 50) : []; if (!rows.length) return bad("rows 없음");
        const payload = rows.map((r: any) => { if (!isDate(r.as_of) || !isDate(r.week_start)) throw new Error("as_of/week_start 형식 오류");
          const n = (v: unknown) => Math.max(0, Math.min(99999, Math.trunc(Number(v) || 0)));
          return { as_of: r.as_of, week_start: r.week_start, online: n(r.online), offline: n(r.offline), grp: n(r.grp ?? r.group), items: Array.isArray(r.items) ? r.items.slice(0, 200) : [], source: String(r.source ?? `수동 입력(${me.name})`).slice(0, 60), taken_at: new Date().toISOString() }; });
        await rest("booking_snapshot?on_conflict=as_of,week_start", { method: "POST", body: JSON.stringify(payload), prefer: "resolution=merge-duplicates" });
        return json({ ok: true, n: payload.length });
      }
      case "항차일지삭제": {
        const d = String(body.sales_date ?? ""); if (!isDate(d)) return bad("sales_date 형식 오류");
        if (!canTouch(d)) return bad("삭제할 수 없는 날짜의 항차일지입니다.", 403);
        const del = await rest(`daily_voyage_log?sales_date=eq.${d}`, { method: "DELETE", prefer: "return=representation" }); return json({ ok: true, deleted: (del as any[]).length });
      }
      case "일일저장": {
        const row = normalizeDaily(body.row, me.name); const d = row.sales_date as string;
        if (!canTouch(d)) return bad(`'입력' 권한은 ${FORM_EDIT_DAYS === 1 ? "당일" : `오늘 포함 최근 ${FORM_EDIT_DAYS}일`}만 입력·수정할 수 있습니다. (${d}) 다른 날짜는 '수정' 권한자에게 요청하세요.`, 403);
        // v2.8 동시 수정 방지: 화면이 기준으로 삼은 updated_at(base_updated_at)과 DB가 다르면 저장 거부 + 최신 행 반환
        // base_updated_at === null → 화면에서는 "미입력"이었음 → DB에 행이 있으면 충돌. force=true 면 검사 생략(사용자가 "내 값으로 덮어쓰기" 선택)
        if (!body.force && body.base_updated_at !== undefined) {
          const cur = (await rest(`daily_sales?sales_date=eq.${d}&select=*`)) as any[];
          const curTs = cur.length ? String(cur[0].updated_at) : null;
          const same = (a: string | null, b: string | null) => (a === null && b === null) || (a !== null && b !== null && Date.parse(a) === Date.parse(b));
          if (!same(curTs, body.base_updated_at === null ? null : String(body.base_updated_at)))
            return json({ ok: false, conflict: true, error: "다른 사용자가 먼저 저장한 내용이 있습니다.", current: cur[0] ?? null }, 409);
        }
        const saved = await rest("daily_sales?on_conflict=sales_date", { method: "POST", body: JSON.stringify([row]), prefer: "resolution=merge-duplicates,return=representation" });
        return json({ ok: true, ...meOut, row: (saved as any[])[0] });
      }
      case "변경확인": { // v2.8 — 폴링용: 날짜별 마지막 저장 시각·저장자만 (일일 입력·항차일지·업무일지)
        const { from, to } = body; if (!isDate(from) || !isDate(to) || from > to) return bad("from/to 형식 오류");
        if ((Date.parse(to) - Date.parse(from)) / 86400000 > 62) return bad("조회 기간은 62일 이내");
        const rows = (await rest(`daily_sales?sales_date=gte.${from}&sales_date=lte.${to}&select=sales_date,updated_at,updated_by&order=sales_date.asc`)) as any[];
        let vlog: any[] = []; try { vlog = (await rest(`daily_voyage_log?sales_date=gte.${from}&sales_date=lte.${to}&select=sales_date,updated_at,updated_by`)) as any[]; } catch { /* 87 미실행 */ }
        const wl = (await rest(`daily_worklog?sales_date=gte.${from}&sales_date=lte.${to}&select=sales_date,id,updated_at,updated_by&order=updated_at.desc&limit=1000`)) as any[];
        const wlBy: Record<string, { n: number; updated_at: string; updated_by: string | null; ids: number[] }> = {};
        for (const w of wl) { const o = wlBy[w.sales_date] ??= { n: 0, updated_at: w.updated_at, updated_by: w.updated_by, ids: [] }; o.n++; o.ids.push(w.id); if (String(w.updated_at) > String(o.updated_at)) { o.updated_at = w.updated_at; o.updated_by = w.updated_by; } }
        return json({ ok: true, now: new Date().toISOString(), rows, voyagelog: vlog, worklog: wlBy });
      }
      case "일일삭제": {
        if (!canEdit) return noEdit(); if (!isDate(body.sales_date)) return bad("sales_date 형식 오류");
        const del = await rest(`daily_sales?sales_date=eq.${body.sales_date}`, { method: "DELETE", prefer: "return=representation" }); return json({ ok: true, deleted: (del as any[]).length });
      }

      // ---- 업무일지 ----
      case "업무저장": {
        const { id, sales_date, content, tags, seq, device_id, author } = body;
        if (!isDate(sales_date)) return bad("sales_date 형식 오류"); const text = String(content ?? "").trim(); if (!text) return bad("내용이 비어 있음");
        const by = String(author ?? "").trim().slice(0, 40) || me.name; // 업무일지 탭에서 적은 작성자 이름(없으면 로그인 이름)
        const tagArr = Array.isArray(tags) ? tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 10) : [];
        if (!canTouch(sales_date)) return bad(`'입력' 권한은 ${FORM_EDIT_DAYS === 1 ? "당일" : `최근 ${FORM_EDIT_DAYS}일`} 업무만 기록·수정할 수 있습니다.`, 403);
        const payload: Record<string, unknown> = { sales_date, content: text.slice(0, 2000), tags: tagArr, seq: Number.isInteger(seq) ? seq : 0, updated_by: by, device_id: device_id ? String(device_id).slice(0, 64) : null };
        if (id) {
          const cur = (await rest(`daily_worklog?id=eq.${Number(id)}&select=id,sales_date`)) as any[]; if (!cur.length) return bad("해당 업무 기록 없음", 404);
          if (!canTouch(cur[0].sales_date)) return bad("수정할 수 없는 날짜의 기록입니다.", 403);
          const up = await rest(`daily_worklog?id=eq.${Number(id)}`, { method: "PATCH", body: JSON.stringify(payload), prefer: "return=representation" }); return json({ ok: true, item: (up as any[])[0] });
        }
        const ins = await rest("daily_worklog", { method: "POST", body: JSON.stringify([payload]), prefer: "return=representation" }); return json({ ok: true, item: (ins as any[])[0] });
      }
      case "업무삭제": {
        const id = Number(body.id); if (!Number.isInteger(id)) return bad("id 오류");
        const cur = (await rest(`daily_worklog?id=eq.${id}&select=id,sales_date`)) as any[]; if (!cur.length) return json({ ok: true, deleted: 0 });
        if (!canTouch(cur[0].sales_date)) return bad("삭제할 수 없는 날짜의 기록입니다.", 403);
        const del = await rest(`daily_worklog?id=eq.${id}`, { method: "DELETE", prefer: "return=representation" }); return json({ ok: true, deleted: (del as any[]).length });
      }
      case "업무검색": {
        const { from, to, tags, q } = body; if (!isDate(from) || !isDate(to) || from > to) return bad("from/to 형식 오류");
        let path = `daily_worklog?sales_date=gte.${from}&sales_date=lte.${to}`;
        if (Array.isArray(tags) && tags.length) path += `&tags=ov.{${tags.map((t) => '"' + String(t).replace(/"/g, "") + '"').join(",")}}`;
        if (q && String(q).trim()) path += `&content=ilike.*${encodeURIComponent(String(q).trim().replace(/[*%]/g, ""))}*`;
        return json({ ok: true, items: await restAll(path, "sales_date.desc,seq.asc,id.asc") });
      }

      // ---- 태그 ----
      case "태그목록": return json({ ok: true, tags: await restAll("daily_worklog_tags?select=name,sort,color", "sort.asc,name.asc") });
      case "태그저장": {
        if (!canEdit) return noEdit(); const list = Array.isArray(body.tags) ? body.tags : [];
        const clean = list.map((t: any, i: number) => ({ name: String(t.name ?? "").trim().slice(0, 30), sort: (i + 1) * 10, color: /^#[0-9a-fA-F]{6}$/.test(String(t.color ?? "")) ? String(t.color) : "#1B3A6B" })).filter((t: any) => t.name);
        if (!clean.length) return bad("태그가 비어 있음");
        await rest(`daily_worklog_tags?name=not.in.(${clean.map((t: any) => '"' + t.name + '"').join(",")})`, { method: "DELETE" });
        await rest("daily_worklog_tags?on_conflict=name", { method: "POST", body: JSON.stringify(clean), prefer: "resolution=merge-duplicates" });
        return json({ ok: true, tags: await restAll("daily_worklog_tags?select=name,sort,color", "sort.asc,name.asc") });
      }
      case "이력": {
        if (!canEdit) return noEdit(); const { from, to } = body; if (!isDate(from) || !isDate(to)) return bad("from/to 형식 오류");
        return json({ ok: true, items: await restAll(`daily_sales_log?logged_at=gte.${from}T00:00:00%2B09:00&logged_at=lte.${to}T23:59:59%2B09:00`, "logged_at.desc") });
      }
      default: return bad(`알 수 없는 작업: ${op}`);
    }
  } catch (e) { return json({ ok: false, error: String((e as Error)?.message ?? e) }, 500); }
}

Deno.serve(handle);
