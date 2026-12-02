-- Harden role mapping and first-organization bootstrap.
create or replace function public.create_initial_organization(org_name text)
returns uuid language plpgsql security definer set search_path = ''
as $$
declare new_org_id uuid;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if exists(select 1 from public.organization_members where user_id=auth.uid()) then
   raise exception 'User already belongs to an organization';
 end if;
 insert into public.organizations(name)
 values (coalesce(nullif(trim(org_name),''),'PRODFLOW'))
 returning id into new_org_id;
 insert into public.organization_members(organization_id,user_id,role)
 values(new_org_id,auth.uid(),'owner');
 insert into public.profiles(id,display_name,app_role,legacy_user_id)
 values(auth.uid(),coalesce(auth.jwt()->>'email',''),'director',null)
 on conflict(id) do update set app_role='director',legacy_user_id=null;
 return new_org_id;
end;
$$;
revoke all on function public.create_initial_organization(text) from public;
grant execute on function public.create_initial_organization(text) to authenticated;

create or replace function public.claim_staff_invite(p_token text)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare v_inv public.production_staff_invites%rowtype; v_email text; v_org_role text;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 select lower(email) into v_email from auth.users where id=auth.uid();
 select * into v_inv from public.production_staff_invites
 where token_hash=encode(extensions.digest(p_token,'sha256'),'hex')
 and lower(email)=v_email and claimed_at is null and expires_at>now() for update;
 if not found then raise exception 'Invitation is invalid, expired, or belongs to another email'; end if;
 v_org_role := case
  when v_inv.app_role in ('director','gen_producer','admin_head','admin') then 'admin'
  when v_inv.app_role='producer' then 'producer'
  when v_inv.app_role in ('manager','member') then 'member'
  else 'viewer' end;
 insert into public.organization_members(organization_id,user_id,role)
 values(v_inv.organization_id,auth.uid(),v_org_role) on conflict do nothing;
 insert into public.profiles(id,display_name,app_role,legacy_user_id)
 values(auth.uid(),coalesce(v_email,''),v_inv.app_role,v_inv.legacy_user_id)
 on conflict(id) do update set app_role=excluded.app_role,legacy_user_id=excluded.legacy_user_id;
 update public.production_staff_invites set claimed_by=auth.uid(),claimed_at=now() where id=v_inv.id;
 return jsonb_build_object('organization_id',v_inv.organization_id,'app_role',v_inv.app_role,'legacy_user_id',v_inv.legacy_user_id);
end;
$$;
revoke all on function public.claim_staff_invite(text) from public;
grant execute on function public.claim_staff_invite(text) to authenticated;

create or replace function private.can_write_production(p_org_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$ select private.has_org_role(p_org_id,array['owner','admin','producer']); $$;

create or replace function private.can_edit_production_task(p_org_id uuid,p_assignee text,p_assigned_by text)
returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin','producer'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id in (p_assignee,p_assigned_by));
$$;
revoke all on function private.can_edit_production_task(uuid,text,text) from public;
grant execute on function private.can_edit_production_task(uuid,text,text) to authenticated;

drop policy if exists production_tasks_insert_members on public.production_tasks;
drop policy if exists production_tasks_update_members on public.production_tasks;
drop policy if exists production_tasks_insert_assigned on public.production_tasks;
drop policy if exists production_tasks_update_assigned on public.production_tasks;
create policy production_tasks_insert_assigned on public.production_tasks
for insert to authenticated with check (private.can_edit_production_task(organization_id,assignee_legacy_id,assigned_by_legacy_id));
create policy production_tasks_update_assigned on public.production_tasks
for update to authenticated using (private.can_edit_production_task(organization_id,assignee_legacy_id,assigned_by_legacy_id))
with check (private.can_edit_production_task(organization_id,assignee_legacy_id,assigned_by_legacy_id));
