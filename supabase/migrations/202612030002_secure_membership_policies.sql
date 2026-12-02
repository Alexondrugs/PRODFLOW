-- Break organization_members RLS recursion and centralize membership checks.
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create or replace function private.is_org_member(p_org_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.organization_members m
    where m.organization_id = p_org_id and m.user_id = (select auth.uid())
  );
$$;

create or replace function private.has_org_role(p_org_id uuid, p_roles text[])
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.organization_members m
    where m.organization_id = p_org_id
      and m.user_id = (select auth.uid())
      and m.role = any(p_roles)
  );
$$;

create or replace function private.can_assign_org_role(p_org_id uuid, p_new_role text)
returns boolean language sql stable security definer set search_path = ''
as $$
  select private.has_org_role(p_org_id, array['owner'])
    or (private.has_org_role(p_org_id, array['admin'])
        and p_new_role in ('producer','member','viewer'));
$$;

create or replace function private.can_remove_org_member(p_org_id uuid, p_target_user uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
  select private.has_org_role(p_org_id, array['owner'])
    or (private.has_org_role(p_org_id, array['admin'])
        and exists (
          select 1 from public.organization_members target
          where target.organization_id = p_org_id
            and target.user_id = p_target_user
            and target.role in ('producer','member','viewer')
        ));
$$;

revoke all on function private.is_org_member(uuid) from public;
revoke all on function private.has_org_role(uuid,text[]) from public;
revoke all on function private.can_assign_org_role(uuid,text) from public;
revoke all on function private.can_remove_org_member(uuid,uuid) from public;
grant execute on function private.is_org_member(uuid) to authenticated;
grant execute on function private.has_org_role(uuid,text[]) to authenticated;
grant execute on function private.can_assign_org_role(uuid,text) to authenticated;
grant execute on function private.can_remove_org_member(uuid,uuid) to authenticated;

drop policy if exists "members can read their organizations" on public.organizations;
create policy "members can read their organizations" on public.organizations
for select to authenticated using (private.is_org_member(id));

drop policy if exists "members can read organization membership" on public.organization_members;
create policy "members can read organization membership" on public.organization_members
for select to authenticated using (private.is_org_member(organization_id));
drop policy if exists "admins add organization members" on public.organization_members;
create policy "admins add organization members" on public.organization_members
for insert to authenticated with check (private.can_assign_org_role(organization_id, role));
drop policy if exists "admins update organization members" on public.organization_members;
create policy "admins update organization members" on public.organization_members
for update to authenticated using (private.has_org_role(organization_id, array['owner','admin']))
with check (private.can_assign_org_role(organization_id, role));
drop policy if exists "admins remove organization members" on public.organization_members;
create policy "admins remove organization members" on public.organization_members
for delete to authenticated using (private.can_remove_org_member(organization_id, user_id));

drop policy if exists "members read projects" on public.projects;
create policy "members read projects" on public.projects
for select to authenticated using (private.is_org_member(organization_id));
drop policy if exists "producers create projects" on public.projects;
create policy "producers create projects" on public.projects
for insert to authenticated with check (private.has_org_role(organization_id, array['owner','admin','producer']));
drop policy if exists "producers update projects" on public.projects;
create policy "producers update projects" on public.projects
for update to authenticated using (private.has_org_role(organization_id, array['owner','admin','producer']))
with check (private.has_org_role(organization_id, array['owner','admin','producer']));
drop policy if exists "admins delete projects" on public.projects;
create policy "admins delete projects" on public.projects
for delete to authenticated using (private.has_org_role(organization_id, array['owner','admin']));

drop policy if exists "members read tasks" on public.tasks;
create policy "members read tasks" on public.tasks
for select to authenticated using (private.is_org_member(organization_id));
drop policy if exists "members create tasks" on public.tasks;
create policy "members create tasks" on public.tasks
for insert to authenticated with check (private.has_org_role(organization_id, array['owner','admin','producer','member']));
drop policy if exists "members update tasks" on public.tasks;
create policy "members update tasks" on public.tasks
for update to authenticated using (private.has_org_role(organization_id, array['owner','admin','producer','member']))
with check (private.has_org_role(organization_id, array['owner','admin','producer','member']));
drop policy if exists "admins delete tasks" on public.tasks;
create policy "admins delete tasks" on public.tasks
for delete to authenticated using (private.has_org_role(organization_id, array['owner','admin']));

drop policy if exists "members read activity log" on public.activity_log;
create policy "members read activity log" on public.activity_log
for select to authenticated using (private.is_org_member(organization_id));
drop policy if exists "members add activity log" on public.activity_log;
create policy "members add activity log" on public.activity_log
for insert to authenticated with check (actor_id = (select auth.uid()) and private.is_org_member(organization_id));
