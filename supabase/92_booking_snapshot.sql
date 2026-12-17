-- =====================================================================
-- 92_booking_snapshot.sql — 예약 시점별 스냅샷 (v2.13, 2026-12-17)
-- 기준일(as_of, 보통 일요일)마다 대상 주(week_start, 월요일)별 비즈메카 예약 인원을 그대로 저장
-- 「예약 현황」 양식(전주 시점 vs 이번 시점 누적·증감)은 이 표의 두 기준일을 비교해 만든다
-- items 예: [{"id":"131418278","date":"2027-01-01","title":"[해돋이크루즈] 온라인 103명(32팀) / 오프라인 6명(2팀)",
--             "segs":[{"cat":"online","name":"온라인","n":103},{"cat":"offline","name":"오프라인","n":6}],"reg":"2026-12-11 08:55","upd":"2026-12-17 13:01"}]
-- 실행: 91 다음에 SQL Editor 에서 Run (멱등, 삭제 문 없음)
-- =====================================================================
create table if not exists public.booking_snapshot (
  as_of       date not null,                         -- 기준일(조회한 날, 보통 일요일)
  week_start  date not null,                         -- 대상 주 월요일
  online      int  not null default 0,
  offline     int  not null default 0,
  grp         int  not null default 0,
  items       jsonb not null default '[]'::jsonb,    -- 일정 목록(제목·분류·인원·등록일·수정일)
  source      text,                                  -- '비즈메카 갱신(이름)' / '양식 입력' 등
  taken_at    timestamptz not null default now(),
  primary key (as_of, week_start)
);
comment on table public.booking_snapshot is '예약 시점별 스냅샷 — 기준일(as_of)×대상 주(week_start)별 비즈메카 예약 인원(온라인/오프라인/단체)과 일정 목록';
create index if not exists booking_snapshot_week_idx on public.booking_snapshot(week_start, as_of);
alter table public.booking_snapshot enable row level security;

select table_name from information_schema.tables where table_name='booking_snapshot';
