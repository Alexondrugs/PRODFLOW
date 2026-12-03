alter table public.production_tasks
  add column if not exists completed_at timestamptz,
  add column if not exists completed_by uuid references auth.users(id) on delete set null,
  add column if not exists canceled_at timestamptz,
  add column if not exists canceled_by uuid references auth.users(id) on delete set null,
  add column if not exists cancel_reason text,
  add column if not exists due_change_reason text;

create table if not exists public.production_task_history (
  id bigint generated always as identity primary key,
  organization_id uuid not null references public.organizations(id) on delete cascade,
  task_id uuid references public.production_tasks(id) on delete set null,
  legacy_task_id text,
  actor_id uuid references auth.users(id) on delete set null,
  event_type text not null,
  from_status text,
  to_status text,
  from_due_date date,
  to_due_date date,
  reason text,
  changes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists production_task_history_task_created_idx on public.production_task_history(task_id,created_at desc);
create index if not exists production_task_history_org_created_idx on public.production_task_history(organization_id,created_at desc);
alter table public.production_task_history enable row level security;
revoke all on public.production_task_history from anon,authenticated;
grant select on public.production_task_history to authenticated;
drop policy if exists production_task_history_read_visible on public.production_task_history;
create policy production_task_history_read_visible on public.production_task_history for select to authenticated
using (private.is_org_member(organization_id) and (task_id is null or exists (
 select 1 from public.production_tasks t where t.id=production_task_history.task_id
 and t.organization_id=production_task_history.organization_id
 and private.can_view_production_task(t.organization_id,t.program_legacy_id,t.assignee_legacy_id,t.assigned_by_legacy_id)
)));
create or replace function public.capture_production_task_history()
returns trigger language plpgsql security definer set search_path=''
as $$
declare v_actor uuid:=auth.uid(); v_event text; v_reason text; v_changes jsonb:='{}'::jsonb;
begin
 if tg_op='INSERT' then
  insert into public.production_task_history(organization_id,task_id,legacy_task_id,actor_id,event_type,to_status,to_due_date,changes)
  values(new.organization_id,new.id,new.legacy_id,v_actor,'created',new.status,new.due_date,
    jsonb_build_object('title',new.title,'assignee',new.assignee_legacy_id,'priority',new.priority));
  return new;
 end if;
 if old.status is distinct from new.status then
  v_changes:=v_changes||jsonb_build_object('status',jsonb_build_object('from',old.status,'to',new.status));
  if new.status='done' then
   new.completed_at:=coalesce(new.completed_at,now()); new.completed_by:=v_actor; v_event:='completed';
  elsif old.status='done' then
   new.completed_at:=null; new.completed_by:=null; v_event:='reopened';
  elsif new.status in ('cancelled','canceled') then
   v_reason:=nullif(btrim(coalesce(new.cancel_reason,new.payload->>'cancelReason',new.payload->>'cancellationReason')),'');
   if v_reason is null then raise exception 'Для отмены задачи укажите причину'; end if;
   new.canceled_at:=coalesce(new.canceled_at,now()); new.canceled_by:=v_actor; new.cancel_reason:=v_reason; v_event:='cancelled';
  else v_event:='status_changed'; end if;
 end if;
 if old.due_date is distinct from new.due_date then
  v_reason:=nullif(btrim(coalesce(new.due_change_reason,new.payload->>'dueChangeReason',new.payload->>'rescheduleReason')),'');
  if old.due_date is not null and v_reason is null then raise exception 'Для переноса срока укажите причину'; end if;
  new.due_change_reason:=v_reason;
  v_changes:=v_changes||jsonb_build_object('due_date',jsonb_build_object('from',old.due_date,'to',new.due_date));
  if v_event is null then v_event:='deadline_changed'; end if;
 end if;
 if old.assignee_legacy_id is distinct from new.assignee_legacy_id then
  v_changes:=v_changes||jsonb_build_object('assignee',jsonb_build_object('from',old.assignee_legacy_id,'to',new.assignee_legacy_id));
  if v_event is null then v_event:='assignee_changed'; end if;
 end if;
 if old.priority is distinct from new.priority then
  v_changes:=v_changes||jsonb_build_object('priority',jsonb_build_object('from',old.priority,'to',new.priority));
  if v_event is null then v_event:='task_updated'; end if;
 end if;
 if old.title is distinct from new.title then
  v_changes:=v_changes||jsonb_build_object('title',jsonb_build_object('from',old.title,'to',new.title));
  if v_event is null then v_event:='task_updated'; end if;
 end if;
 if v_event is not null then
  insert into public.production_task_history(organization_id,task_id,legacy_task_id,actor_id,event_type,from_status,to_status,from_due_date,to_due_date,reason,changes)
  values(new.organization_id,new.id,new.legacy_id,v_actor,v_event,old.status,new.status,old.due_date,new.due_date,
   coalesce(v_reason,new.cancel_reason,new.due_change_reason),v_changes);
 end if;
 new.updated_at:=now(); return new;
end; $$;
revoke all on function public.capture_production_task_history() from public,anon,authenticated;
drop trigger if exists production_tasks_history_trigger on public.production_tasks;
create trigger production_tasks_history_trigger before insert or update on public.production_tasks
for each row execute function public.capture_production_task_history();
comment on table public.production_task_history is 'Append-only audit history for production task lifecycle, deadlines, assignments and completion.';