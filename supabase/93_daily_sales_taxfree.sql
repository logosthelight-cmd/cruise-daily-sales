-- 93. 일일매출: 소매(선내 편의점·MD) 면세분 (v2.14, 2026-12-18 실행 완료)
-- 하이포스 매출현황관리 → POS별 → 면세매출액. cvs_rev/goods_rev(VAT포함 매출)에 포함된 금액.
-- VAT별도 환산 = (매출 − 면세) ÷ 1.1 + 면세
alter table public.daily_sales
  add column if not exists cvs_taxfree   integer not null default 0 check (cvs_taxfree >= 0),
  add column if not exists goods_taxfree integer not null default 0 check (goods_taxfree >= 0);
comment on column public.daily_sales.cvs_taxfree is '선내 편의점 매출 중 면세분(하이포스 POS별 면세매출액, VAT포함 매출에 포함된 금액)';
comment on column public.daily_sales.goods_taxfree is 'MD(굿즈샵) 매출 중 면세분(하이포스 POS별 면세매출액)';
