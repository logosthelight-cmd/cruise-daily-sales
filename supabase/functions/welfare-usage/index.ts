// =====================================================================
// welfare-usage  Edge Function  v1.14 (2026-12-20) — 임직원 명단 대조(staff_roster: 명단확인 op + 제출 재검사) · 지인 실제 이용객(actual_name) · 명단 관리 op(관리) · v1.13 (2026-12-18) — 삭제 보관함(welfare_usage_trash: 트리거가 원본 저장) · 삭제내역 조회 · 복원 · v1.12 특별운항(해돋이·커피 오마카세) 연락처 필수 · v1.11 커피 오마카세(11=1항차, 12=2항차) 허용 · v1.10 해돋이크루즈 연락처(phone 11자리) 필수 · v1.9 항차 0=해돋이크루즈(1/1) 허용 · v1.8 항차(voyage 1~5) 추가: 크루즈 승선 시 필수 · 이용구분 굿즈샵→MD 저장
// 천원단지 임직원 할인 이용내역 — QR 폼(익명 제출) + 일일매출앱 권한자 금액 입력·대장 조회
//   - daily-sales 함수와 완전히 분리된 별도 함수. 테이블: welfare_usage (신규) · 계정: daily_sales_users (읽기만)
//   - 세션: daily-sales 와 같은 SESSION_SECRET(HMAC) → 일일매출앱 로그인 토큰을 그대로 사용
//   - 커스텀 헤더 없음(Content-Type text/plain) → CORS 프리플라이트 없음
//   - DB : PostgREST 직접 fetch, DB_SERVICE_KEY 로 RLS 우회
//   - Secrets: DB_SERVICE_KEY(필수) · SESSION_SECRET 또는 EDIT_SECRET(필수, daily-sales 와 동일) · FORM_EDIT_DAYS(선택)
//   - 배포 시 "Verify JWT" 끔 (익명 폼 제출)
// 작업: 진단 / 제출(익명) / 조회 / 금액저장 / 상태변경 / 삭제(관리) / 삭제내역(관리) / 복원(관리)
// =====================================================================

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const DB_KEY = Deno.env.get("DB_SERVICE_KEY") ?? Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const EDIT_SECRET = Deno.env.get("EDIT_SECRET") ?? "";
const SESSION_SECRET = Deno.env.get("SESSION_SECRET") ?? EDIT_SECRET;
const FORM_EDIT_DAYS = Number(Deno.env.get("FORM_EDIT_DAYS") ?? "1");
const VERSION = "welfare-usage v1.14";
const VOYAGES = new Set([0, 1, 2, 3, 4, 5, 11, 12]); // 1~5항차 · 0 해돋이 · 11/12 커피 오마카세 1/2항차

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Headers": "content-type" };
type Role = "입력" | "수정" | "관리";
type User = { id: number; email: string; name: string; role: Role; active: boolean };

const RELATIONS = new Set(["본인", "가족", "지인", "기타"]);
const USE_TYPES = new Set(["크루즈 승선", "MD", "선내매점"]);
// 고객용 QR 폼은 "굿즈샵"으로 표시 → 저장 시 "MD"로 변환
const normUT = (u: string) => (u === "굿즈샵" ? "MD" : u);
// 외상 귀속(credit_org) = 제출 시 소속기관명, 앱에서 자유 텍스트로 수정 가능
const STATUSES = new Set(["접수", "금액확정", "청구완료", "취소"]);
const SELECT = "id,receipt_no,use_date,submitted_at,org_name,staff_name,relation,use_type,voyage,phone,actual_name,ledger,credit_org,pax,amount,self_pay,credit_amt,status,note,consent,consent_at,entered_by,updated_at";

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

// ---------- 세션 (daily-sales 와 동일 방식) ----------
const te = new TextEncoder();
const b64u = (buf: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
async function hmac(data: string) { const k = await crypto.subtle.importKey("raw", te.encode(SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); return b64u(await crypto.subtle.sign("HMAC", k, te.encode(data))); }
async function readToken(tok: unknown): Promise<{ uid: number } | null> {
  if (typeof tok !== "string" || !tok.includes(".")) return null; const [p, sig] = tok.split(".");
  if (sig !== await hmac(p)) return null;
  try { const o = JSON.parse(new TextDecoder().decode(unb64u(p))); if (!o.uid || o.exp < Date.now()) return null; return o; } catch { return null; }
}

// ---------- 유틸 ----------
function nowKST() { return new Date(Date.now() + 9 * 3600 * 1000); }
function todayKST(): string { return nowKST().toISOString().slice(0, 10); }
function isDate(s: unknown): s is string { return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s)); }
function daysAgo(d: string) { return Math.round((Date.parse(todayKST()) - Date.parse(d)) / 86400000); }
function clean(v: unknown, max: number) { return String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max); }
function toIntOrNull(v: unknown, name: string): number | null {
  if (v === null || v === undefined || v === "") return null;
  const n = typeof v === "number" ? v : Number(String(v).replace(/,/g, ""));
  if (!Number.isFinite(n) || !Number.isInteger(n)) throw new Error(`${name}: 정수가 아님 (${v})`);
  if (n < 0) throw new Error(`${name}: 음수 불가`); return n;
}
// 외상 귀속(청구처) = 등록된 소속기관명 (권한자가 앱에서 수정 가능). 대장 분류는 사용하지 않음(ledger null)
function classify(org: string): { ledger: string | null; credit_org: string | null } {
  return { ledger: null, credit_org: org || null };
}
async function nextReceiptNo(useDate: string): Promise<string> {
  const ymd = useDate.replace(/-/g, "").slice(2);
  const rows = (await rest(`welfare_usage?use_date=eq.${useDate}&select=receipt_no&order=id.desc&limit=1`)) as any[];
  let seq = 1; const last = rows[0]?.receipt_no as string | undefined;
  if (last && last.startsWith(`W${ymd}-`)) seq = (Number(last.split("-")[1]) || 0) + 1;
  return `W${ymd}-${String(seq).padStart(4, "0")}`;
}

// ---------- 임직원 명단 대조 (staff_roster) ----------
// 소속기관에 명단이 1명 이상 있으면(applies) 검사 대상. 공백 제거 후 완전일치, active=true 만 통과(found).
const squash = (v: unknown) => String(v ?? "").replace(/\s+/g, "");
async function rosterCheck(org: string, name: string): Promise<{ applies: boolean; found: boolean }> {
  const rows = (await rest(`staff_roster?org=eq.${encodeURIComponent(org)}&select=name,active`)) as any[];
  const applies = rows.length > 0; const n = squash(name);
  const found = applies && rows.some((x) => x.active && squash(x.name) === n);
  return { applies, found };
}
const ROSTER_SELECT = "id,org,dept,name,active,created_at,updated_at";

// ---------- 익명 제출 남용 방지 (인스턴스 메모리, 분당 IP 당 8건) ----------
const hits = new Map<string, number[]>();
function rateLimited(ip: string) {
  const now = Date.now(); const arr = (hits.get(ip) ?? []).filter((t) => now - t < 60000);
  arr.push(now); hits.set(ip, arr); if (hits.size > 5000) hits.clear();
  return arr.length > 8;
}

// ---------- 핸들러 ----------
Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return bad("POST only", 405);
  if (!SUPABASE_URL || !DB_KEY) return bad("서버 설정 오류: DB 키 없음", 500);
  if (!SESSION_SECRET) return bad("서버 설정 오류: SESSION_SECRET/EDIT_SECRET 없음", 500);
  let body: any; try { body = JSON.parse(await req.text()); } catch { return bad("JSON 파싱 실패"); }
  const op = String(body?.작업 ?? "");
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";

  try {
    // ---- 인증 불필요 ----
    if (op === "진단") return json({ ok: true, version: VERSION, today: todayKST() });

    if (op === "명단확인") { // QR 폼: 소속기관+성명이 명단에 있는지 (명단 자체는 내려주지 않음)
      if (rateLimited(ip)) return bad("잠시 후 다시 시도해 주세요.", 429);
      const org = clean(body.org_name, 60), name = clean(body.staff_name, 30);
      if (org.length < 2 || squash(name).length < 2) return json({ ok: true, applies: false, found: false });
      const rc = await rosterCheck(org, name);
      return json({ ok: true, ...rc });
    }

    if (op === "제출") {
      if (body.website) return json({ ok: true, receipt_no: "W000000-0000" }); // 허니팟(봇) — 저장하지 않음
      if (rateLimited(ip)) return bad("잠시 후 다시 시도해 주세요. (요청이 너무 많습니다)", 429);
      if (body.consent !== true) return bad("개인정보 수집·이용 동의가 필요합니다.");
      const org_name = clean(body.org_name, 60), staff_name = clean(body.staff_name, 30);
      const relation = clean(body.relation, 10), use_type = normUT(clean(body.use_type, 20));
      if (org_name.length < 2) return bad("명함상 소속기관을 입력해 주세요.");
      if (staff_name.length < 2) return bad("명함상 성명을 입력해 주세요.");
      if (!RELATIONS.has(relation)) return bad("본인과의 관계를 선택해 주세요.");
      if (!USE_TYPES.has(use_type)) return bad("이용구분을 선택해 주세요.");
      const rc = await rosterCheck(org_name, staff_name);
      if (rc.applies && !rc.found) return bad("임직원 명단에 없는 이름입니다. 명함상 성명을 확인해 주세요.");
      let actual_name: string | null = null;
      if (relation === "지인" && body.actual_name !== undefined) { actual_name = clean(body.actual_name, 30); if (actual_name.length < 2) return bad("실제 이용객 성명을 입력해 주세요."); } // 필수 여부는 폼에서 검사(구버전 폼 호환)
      let pax: number | null = null;
      if (use_type === "크루즈 승선") { pax = toIntOrNull(body.pax, "탑승 인원"); if (pax === null || pax < 1) return bad("탑승 인원을 1명 이상 입력해 주세요."); }
      let voyage: number | null = null;
      if (use_type === "크루즈 승선" && body.voyage !== undefined) { voyage = toIntOrNull(body.voyage, "항차"); if (voyage === null || !VOYAGES.has(voyage)) return bad("항차를 선택해 주세요."); } // 필수 여부는 폼에서 검사(구버전 폼 호환)
      let phone: string | null = null;
      if (voyage === 0 || voyage === 11 || voyage === 12) { phone = String(body.phone ?? "").replace(/\D/g, ""); if (phone.length !== 11) return bad("연락처를 숫자 11자리로 입력해 주세요. (예: 01012345678)"); }
      const use_date = todayKST(); const cls = classify(org_name);
      const row: Record<string, unknown> = {
        use_date, org_name, staff_name, relation, use_type, pax, voyage, phone, actual_name, ledger: cls.ledger, credit_org: cls.credit_org,
        status: "접수", consent: true, consent_at: new Date().toISOString(),
        device_id: clean(body.device_id, 64) || null, ua: clean(req.headers.get("user-agent"), 200) || null, ip,
      };
      let saved: any = null;
      for (let attempt = 0; attempt < 3 && !saved; attempt++) {
        row.receipt_no = await nextReceiptNo(use_date);
        try { saved = ((await rest("welfare_usage", { method: "POST", body: JSON.stringify([row]), prefer: "return=representation" })) as any[])[0]; }
        catch (e) { if (!String(e).includes("23505")) throw e; } // 접수번호 중복이면 재시도
      }
      if (!saved) throw new Error("접수번호 생성 실패 — 다시 시도해 주세요.");
      return json({ ok: true, receipt_no: saved.receipt_no, use_date: saved.use_date, submitted_at: saved.submitted_at, org_name, staff_name, relation, use_type, pax, voyage, phone, actual_name });
    }

    // ---- 세션 필요 (일일매출앱 로그인) ----
    const tok = await readToken(body.세션);
    if (!tok) return json({ ok: false, error: "로그인이 필요합니다.", login: true }, 401);
    const urows = (await rest(`daily_sales_users?id=eq.${tok.uid}&select=id,email,name,role,active`)) as any[]; const me: User = urows[0];
    if (!me || !me.active) return json({ ok: false, error: "계정이 없거나 비활성화되었습니다.", login: true }, 401);
    const role: Role = me.role; const canEdit = role === "수정" || role === "관리"; const isAdmin = role === "관리";
    const canTouch = (d: string) => { if (canEdit) return true; const a = daysAgo(d); return a >= 0 && a < FORM_EDIT_DAYS; };

    switch (op) {
      case "조회": {
        const from = isDate(body.from) ? body.from : todayKST(); const to = isDate(body.to) ? body.to : from;
        if (from > to) return bad("기간 오류");
        const q = [`use_date=gte.${from}`, `use_date=lte.${to}`];
        if (STATUSES.has(body.status)) q.push(`status=eq.${encodeURIComponent(body.status)}`);
        const rows = (await rest(`welfare_usage?${q.join("&")}&select=${SELECT}&order=use_date.asc,id.asc&limit=5000`)) as any[];
        return json({ ok: true, rows, from, to, today: todayKST(), user: { id: me.id, name: me.name, role }, version: VERSION });
      }
      case "금액저장": {
        const id = Number(body.id); if (!Number.isInteger(id) || id <= 0) return bad("id 오류");
        const cur = ((await rest(`welfare_usage?id=eq.${id}&select=${SELECT}`)) as any[])[0]; if (!cur) return bad("해당 내역이 없습니다.", 404);
        if (!canTouch(cur.use_date)) return bad(`'입력' 권한은 당일(최근 ${FORM_EDIT_DAYS}일) 내역만 수정할 수 있습니다.`, 403);
        if (cur.status === "청구완료" && !canEdit) return bad("청구완료 건은 '수정' 이상 권한만 변경 가능합니다.", 403);
        const patch: Record<string, unknown> = { entered_by: me.name };
        const amount = toIntOrNull(body.amount, "이용금액"), self_pay = toIntOrNull(body.self_pay, "본인부담"), credit_amt = toIntOrNull(body.credit_amt, "외상액");
        if (amount !== null && self_pay !== null && credit_amt !== null && self_pay + credit_amt !== amount) return bad("본인부담 + 외상액이 이용금액과 맞지 않습니다.");
        patch.amount = amount; patch.self_pay = self_pay; patch.credit_amt = credit_amt;
        patch.pax = toIntOrNull(body.pax, "인원");
        if (body.voyage !== undefined) { const v = toIntOrNull(body.voyage, "항차"); if (v !== null && !VOYAGES.has(v)) return bad("항차 값 오류"); patch.voyage = v; }
        if (body.phone !== undefined) { const v = String(body.phone ?? "").replace(/\D/g, ""); if (v && v.length !== 11) return bad("연락처는 숫자 11자리"); patch.phone = v || null; }
        if (body.credit_org !== undefined) { const v = clean(body.credit_org, 40); patch.credit_org = v || null; } // 청구처 직접 입력(자유 텍스트)
        if (body.use_type !== undefined) { const ut = normUT(String(body.use_type)); if (!USE_TYPES.has(ut)) return bad("이용구분 오류"); patch.use_type = ut; }
        if (body.relation !== undefined) { if (!RELATIONS.has(body.relation)) return bad("관계 오류"); patch.relation = body.relation; }
        if (body.note !== undefined) patch.note = clean(body.note, 300) || null;
        if (body.actual_name !== undefined) patch.actual_name = clean(body.actual_name, 30) || null;
        if (body.org_name !== undefined) { const v = clean(body.org_name, 60); if (v.length < 2) return bad("소속기관 오류"); patch.org_name = v; }
        if (body.staff_name !== undefined) { const v = clean(body.staff_name, 30); if (v.length < 2) return bad("성명 오류"); patch.staff_name = v; }
        if (cur.status !== "취소" && cur.status !== "청구완료") patch.status = amount !== null ? "금액확정" : "접수";
        const out = ((await rest(`welfare_usage?id=eq.${id}`, { method: "PATCH", body: JSON.stringify(patch), prefer: "return=representation" })) as any[])[0];
        return json({ ok: true, row: out });
      }
      case "상태변경": { // 청구완료 / 취소 / 접수 복원 — 수정 이상
        if (!canEdit) return bad("이 작업은 '수정' 이상 권한이 필요합니다.", 403);
        const ids = (Array.isArray(body.ids) ? body.ids : [body.id]).map(Number).filter((n: number) => Number.isInteger(n) && n > 0);
        const status = String(body.status ?? ""); if (!ids.length || !STATUSES.has(status)) return bad("ids / status 오류");
        const out = (await rest(`welfare_usage?id=in.(${ids.join(",")})`, { method: "PATCH", body: JSON.stringify({ status, entered_by: me.name }), prefer: "return=representation" })) as any[];
        return json({ ok: true, count: out.length });
      }
      // ---- 임직원 명단 관리 (관리 권한) ----
      case "명단조회": {
        if (!isAdmin) return bad("명단 관리는 관리자만 가능합니다.", 403);
        const rows = (await rest(`staff_roster?select=${ROSTER_SELECT}&order=org.asc,dept.asc.nullslast,name.asc&limit=5000`)) as any[];
        return json({ ok: true, rows });
      }
      case "명단추가": { // rows: [{org, dept, name}] — 성명 공백 제거, 중복(org,name)은 건너뜀
        if (!isAdmin) return bad("명단 관리는 관리자만 가능합니다.", 403);
        const list = (Array.isArray(body.rows) ? body.rows : [body]).map((r: any) => ({ org: clean(r.org, 60), dept: clean(r.dept, 40) || null, name: squash(clean(r.name, 30)) }))
          .filter((r: any) => r.org.length >= 2 && r.name.length >= 2);
        if (!list.length) return bad("추가할 이름이 없습니다.");
        const out = (await rest("staff_roster?on_conflict=org,name", { method: "POST", body: JSON.stringify(list), prefer: "resolution=ignore-duplicates,return=representation" })) as any[];
        return json({ ok: true, added: out.length, skipped: list.length - out.length });
      }
      case "명단변경": { // id + {dept?, name?, active?}
        if (!isAdmin) return bad("명단 관리는 관리자만 가능합니다.", 403);
        const id = Number(body.id); if (!Number.isInteger(id) || id <= 0) return bad("id 오류");
        const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
        if (body.dept !== undefined) patch.dept = clean(body.dept, 40) || null;
        if (body.name !== undefined) { const v = squash(clean(body.name, 30)); if (v.length < 2) return bad("성명 오류"); patch.name = v; }
        if (body.active !== undefined) patch.active = !!body.active;
        try {
          const out = ((await rest(`staff_roster?id=eq.${id}`, { method: "PATCH", body: JSON.stringify(patch), prefer: "return=representation" })) as any[])[0];
          return json({ ok: true, row: out });
        } catch (e) { if (String(e).includes("23505")) return bad("이미 명단에 있는 이름입니다."); throw e; }
      }
      case "명단삭제": {
        if (!isAdmin) return bad("명단 관리는 관리자만 가능합니다.", 403);
        const id = Number(body.id); if (!Number.isInteger(id) || id <= 0) return bad("id 오류");
        await rest(`staff_roster?id=eq.${id}`, { method: "DELETE" });
        return json({ ok: true });
      }
      case "삭제": {
        if (!isAdmin) return bad("삭제는 관리자만 가능합니다.", 403);
        const id = Number(body.id); if (!Number.isInteger(id) || id <= 0) return bad("id 오류");
        const del = (await rest(`welfare_usage?id=eq.${id}`, { method: "DELETE", prefer: "return=representation" })) as any[];
        if (!del.length) return bad("해당 내역이 없습니다.", 404);
        // v1.13 삭제 보관함: DB 트리거가 원본을 welfare_usage_trash 에 저장 → 삭제한 사람만 기록
        try { await rest(`welfare_usage_trash?usage_id=eq.${id}&deleted_by=is.null`, { method: "PATCH", body: JSON.stringify({ deleted_by: me.name }) }); } catch { /* 보관함 표 미생성 시 무시 */ }
        return json({ ok: true, receipt_no: del[0].receipt_no });
      }
      case "삭제내역": { // v1.13 — 최근 삭제된 내역(보관함)
        if (!isAdmin) return bad("삭제 내역은 관리자만 볼 수 있습니다.", 403);
        const days = Math.min(400, Math.max(1, Number(body.days) || 90));
        const since = new Date(Date.now() - days * 86400000).toISOString();
        const rows = (await rest(`welfare_usage_trash?deleted_at=gte.${since}&select=trash_id,usage_id,receipt_no,use_date,data,deleted_at,deleted_by,restored_at,restored_by&order=deleted_at.desc&limit=500`)) as any[];
        return json({ ok: true, rows });
      }
      case "복원": { // v1.13 — 보관함의 원본을 같은 id·접수번호로 되살림
        if (!isAdmin) return bad("복원은 관리자만 가능합니다.", 403);
        const tid = Number(body.trash_id); if (!Number.isInteger(tid) || tid <= 0) return bad("trash_id 오류");
        const t = ((await rest(`welfare_usage_trash?trash_id=eq.${tid}&select=*`)) as any[])[0]; if (!t) return bad("보관함에 없는 내역입니다.", 404);
        if (t.restored_at) return bad("이미 복원된 내역입니다.");
        const dup = (await rest(`welfare_usage?or=(id.eq.${Number(t.usage_id)},receipt_no.eq.${encodeURIComponent(String(t.receipt_no ?? ""))})&select=id`)) as any[];
        if (dup.length) return bad("같은 id 또는 접수번호의 내역이 이미 있습니다.");
        const row = { ...t.data }; row.updated_at = new Date().toISOString();
        const out = ((await rest("welfare_usage", { method: "POST", body: JSON.stringify([row]), prefer: "return=representation" })) as any[])[0];
        await rest(`welfare_usage_trash?trash_id=eq.${tid}`, { method: "PATCH", body: JSON.stringify({ restored_at: new Date().toISOString(), restored_by: me.name }) });
        return json({ ok: true, row: out });
      }
      default: return bad(`알 수 없는 작업: ${op}`);
    }
  } catch (e) {
    return bad(String((e as Error)?.message ?? e), 500);
  }
});

