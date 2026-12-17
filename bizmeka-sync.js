/* 비즈메카 예약 갱신 (일일매출앱 v2.13)
 * 즐겨찾기 버튼이 비즈메카 일정 화면에서 이 파일을 불러와 실행합니다.
 * 이번 주부터 다음 달 말까지의 크루즈 일정([크루즈N항차]·[해돋이크루즈] 등)과 등록일·수정일을 읽어 앱 서버로 보냅니다.
 * 서버는 ① 주별 일자 예약(전주 일요일 등록분) ② 조회 시점 스냅샷(예약 현황 양식용)을 저장합니다.
 * 기준: 각 주의 전주 일요일 23:59(KST)까지 등록된 일정만 집계 (서버에서 계산)
 */
(async function () {
  const FN = 'https://tyottfcnjevrvbngcwsw.supabase.co/functions/v1/daily-sales';
  const CAL = 'https://ezgroupware.bizmeka.com/groupware/planner/calendar.do';
  const key = window.__DS_BK_KEY;
  // ---- 결과 표시 상자 ----
  const box = document.getElementById('dsBkBox') || document.createElement('div');
  box.id = 'dsBkBox';
  box.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:380px;max-height:80vh;overflow:auto;background:#fff;color:#0F2340;border:2px solid #1B3A6B;border-radius:10px;padding:14px 16px;font:13px/1.5 "Malgun Gothic",sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.25)';
  document.body.appendChild(box);
  const show = (html) => { box.innerHTML = '<div style="text-align:right"><a href="#" id="dsBkX" style="color:#888;text-decoration:none">✕ 닫기</a></div>' + html; box.querySelector('#dsBkX').onclick = (e) => { e.preventDefault(); box.remove(); }; };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  try {
    if (!key) throw new Error('갱신 키가 없습니다. 앱 「예약·탑승」 탭에서 버튼을 다시 만들어 주세요.');
    const J = window.jQuery;
    if (location.host !== 'ezgroupware.bizmeka.com' || !J || !J('.fc').length || !J.fn.fullCalendar) {
      show('<b>비즈메카 일정 화면에서 눌러 주세요.</b><br>지금 일정 화면으로 이동합니다. 이동 후 버튼을 한 번 더 눌러 주세요.');
      setTimeout(() => { location.href = CAL; }, 1500); return;
    }
    const $c = J('.fc').first();
    // ---- 대상 주: 이번 주·다음 주 (KST) ----
    const kst = new Date(Date.now() + 9 * 3600e3);
    const iso = (d) => d.toISOString().slice(0, 10);
    const dow = (kst.getUTCDay() + 6) % 7; // 월=0
    const thisMon = new Date(Date.UTC(kst.getUTCFullYear(), kst.getUTCMonth(), kst.getUTCDate() - dow));
    // 대상: 이번 주부터 다음 달 말일이 속한 주까지 (예약 현황 양식의 월 단위 스냅샷용)
    const nmEnd = new Date(Date.UTC(kst.getUTCFullYear(), kst.getUTCMonth() + 2, 0));
    const mons = []; for (let m = thisMon; m <= nmEnd; m = new Date(m.getTime() + 7 * 86400e3)) mons.push(iso(m));
    const from = mons[0], to = iso(new Date(Date.parse(mons[mons.length - 1]) + 6 * 86400e3));
    const today = iso(kst);
    show('비즈메카 일정 읽는 중… (' + from + ' ~ ' + to + ')');
    // ---- 일정 수집 (월 경계 대비 시작·끝 날짜 두 번 이동) ----
    const keep = $c.fullCalendar('getDate');
    const evMap = new Map();
    const months = []; for (let d = new Date(Date.UTC(+from.slice(0, 4), +from.slice(5, 7) - 1, 1)); iso(d) <= to; d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1))) months.push(iso(d));
    for (const d of months) {
      $c.fullCalendar('gotoDate', d);
      await new Promise((r) => setTimeout(r, 2500));
      $c.fullCalendar('clientEvents').forEach((e) => {
        if (!e.start || !/^\[[^\]]*크루즈/.test(e.title || '')) return;
        const sd = e.start.format('YYYY-MM-DD');
        if (sd < from || sd > to) return;
        evMap.set(String(e.id || e._id), { id: String(e.id || e._id), date: sd, title: String(e.title).trim() });
      });
    }
    try { $c.fullCalendar('gotoDate', keep); } catch (e) { /* 무시 */ }
    const evs = [...evMap.values()];
    if (!evs.length) { show('<b style="color:#B42318">크루즈 일정을 하나도 읽지 못했습니다.</b><br>일정 화면이 다 열린 뒤 다시 눌러 주세요. (기존 예약값은 그대로 둡니다)'); return; }
    // ---- 일정별 등록일 (상세 보기에서 registDate) ----
    show('등록일 확인 중… 0 / ' + evs.length);
    let done = 0;
    const one = async (ev) => {
      try {
        const h = await fetch('/groupware/planner/popupQuickView.do?scheduleId=' + encodeURIComponent(ev.id), { credentials: 'include' }).then((r) => r.text());
        const m = h.match(/"registDate"\s*:\s*(\d{10,})/); ev.reg = m ? Number(m[1]) : null;
        const u = h.match(/"updateDate"\s*:\s*(\d{10,})/); ev.upd = u ? Number(u[1]) : null;
      } catch (e) { ev.reg = null; }
      done++; if (done % 5 === 0) show('등록일 확인 중… ' + done + ' / ' + evs.length);
    };
    for (let i = 0; i < evs.length; i += 5) await Promise.all(evs.slice(i, i + 5).map(one));
    // ---- 서버 전송 ----
    const weeks = mons.map((m) => { const end = iso(new Date(Date.parse(m) + 6 * 86400e3)); return { week_start: m, events: evs.filter((e) => e.date >= m && e.date <= end) }; });
    const r = await fetch(FN, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ 작업: '예약자동갱신', 세션: key, as_of: today, weeks }) });
    const j = await r.json().catch(() => ({ ok: false, error: 'HTTP ' + r.status }));
    if (!j.ok) throw new Error(j.error || '서버 오류');
    const md = (s) => Number(s.slice(5, 7)) + '/' + Number(s.slice(8, 10));
    let html = `<b style="font-size:14px">✅ 예약현황 갱신 완료</b> <span style="color:#667">(${md(j.as_of || today)} 시점 스냅샷 저장)</span>`;
    j.weeks.forEach((w) => {
      const end = iso(new Date(Date.parse(w.week_start) + 6 * 86400e3));
      html += `<div style="margin-top:10px;padding-top:8px;border-top:1px solid #D6DEE8"><b>${md(w.week_start)}~${md(end)} 주</b> <span style="color:#667">(기준 ${md(w.as_of)} 일)</span><br>`
        + `온라인 <b>${w.total.online}</b> · 현장 개인 <b>${w.total.offline}</b> · 단체 <b>${w.total.group}</b> <span style="color:#667">(${w.counted}건)</span>`
        + (w.snapshot ? `<br><span style="color:#667">현재 전체: 온라인 ${w.snapshot.online} · 오프라인 ${w.snapshot.offline} · 단체 ${w.snapshot.grp}</span>` : '');
      if (w.late.length) html += `<br><span style="color:#B42318">기준일 이후 등록 ${w.late.length}건 제외</span><div style="color:#667;font-size:12px">${w.late.map(esc).join('<br>')}</div>`;
      if (w.skip.length) html += `<br><span style="color:#667">인원 없음·형식 다름 ${w.skip.length}건 제외: ${w.skip.map(esc).join(', ')}</span>`;
      html += '</div>';
    });
    html += '<div style="margin-top:10px;color:#667;font-size:12px">앱 「예약·탑승」 탭에서 새로고침하면 반영됩니다.</div>';
    show(html);
  } catch (e) {
    show('<b style="color:#B42318">갱신 실패</b><br>' + esc(e.message || e));
  }
})();
