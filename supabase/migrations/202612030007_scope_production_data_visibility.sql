-- Enforce per-pilot and per-task visibility using the app's legacy membership model.
create or replace function private.can_view_production_task(
 p_org_id uuid,p_program_legacy_id text,p_assignee text,p_assigned_by text
) returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id in (p_assignee,p_assigned_by))
 or exists(
   select 1 from public.production_program_members m
   join public.profiles p on p.id=(select auth.uid())
   where m.organization_id=p_org_id and m.user_legacy_id=p.legacy_user_id
     and m.status='confirmed' and m.position='руководитель'
     and m.payload->>'programId'=p_program_legacy_id
 );
$$;
revoke all on function private.can_view_production_task(uuid,text,text,text) from public;
grant execute on function private.can_view_production_task(uuid,text,text,text) to authenticated;

drop policy if exists production_pilots_read_members on public.production_pilots;
create policy production_pilots_read_members on public.production_pilots
for select to authenticated using (
 private.is_org_member(organization_id)
 and (private.has_org_role(organization_id,array['owner','admin'])
   or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and payload->'accessUserIds' ? p.legacy_user_id))
);
drop policy if exists production_pilots_insert_members on public.production_pilots;
drop policy if exists production_pilots_insert_admins on public.production_pilots;
create policy production_pilots_insert_admins on public.production_pilots
for insert to authenticated with check (private.has_org_role(organization_id,array['owner','admin']));
drop policy if exists production_pilots_update_members on public.production_pilots;
drop policy if exists production_pilots_update_admins on public.production_pilots;
create policy production_pilots_update_admins on public.production_pilots
for update to authenticated using (private.has_org_role(organization_id,array['owner','admin']))
with check (private.has_org_role(organization_id,array['owner','admin']));

drop policy if exists production_tasks_read_members on public.production_tasks;
drop policy if exists production_tasks_read_assigned on public.production_tasks;
create policy production_tasks_read_assigned on public.production_tasks
for select to authenticated using (
 private.is_org_member(organization_id)
 and private.can_view_production_task(organization_id,program_legacy_id,assignee_legacy_id,assigned_by_legacy_id)
);

drop policy if exists production_notifications_read_members on public.production_notifications;
drop policy if exists production_notifications_read_recipient on public.production_notifications;
create policy production_notifications_read_recipient on public.production_notifications
for select to authenticated using (
 private.has_org_role(organization_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id=recipient_legacy_id)
);

drop policy if exists production_staff_read_members on public.production_staff;
create policy production_staff_read_admins on public.production_staff
for select to authenticated using (private.has_org_role(organization_id,array['owner','admin','producer']));
