-- 94. 임직원 할인 내역 삭제 보관함 (welfare-usage v1.13)
-- welfare_usage 행이 삭제되면 트리거가 원본 전체를 welfare_usage_trash 에 저장 → 앱 「🗑 삭제 내역」에서 복원
create table if not exists public.welfare_usage_trash (
  trash_id bigserial primary key,
  usage_id bigint not null,
  receipt_no text,
  use_date date,
  data jsonb not null,
  deleted_at timestamptz not null default now(),
  deleted_by text,
  restored_at timestamptz,
  restored_by text
);
create index if not exists welfare_usage_trash_deleted_at on public.welfare_usage_trash (deleted_at desc);
alter table public.welfare_usage_trash enable row level security;
comment on table public.welfare_usage_trash is '임직원 할인 내역 삭제 보관함 — welfare_usage 행이 삭제되면 트리거가 원본 전체를 저장(복원용)';
create or replace function public.welfare_usage_to_trash() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.welfare_usage_trash (usage_id, receipt_no, use_date, data) values (old.id, old.receipt_no, old.use_date, to_jsonb(old));
  return old;
end $$;
revoke all on function public.welfare_usage_to_trash() from public, anon, authenticated;
create trigger trg_welfare_usage_trash after delete on public.welfare_usage for each row execute function public.welfare_usage_to_trash();
