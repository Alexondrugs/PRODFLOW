-- Allow the organization owner to assign the system creator role through a staff invitation.
-- Admins may not grant creator or other privileged application roles.
create or replace function public.create_staff_invite(
  p_email text,
  p_legacy_user_id text,
  p_app_role text
) returns text language plpgsql security definer set search_path = ''
as $$
declare v_org uuid; v_token text; v_actor_role text;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 select organization_id,role into v_org,v_actor_role
 from public.organization_members
 where user_id=auth.uid() and role in ('owner','admin')
 order by created_at limit 1;
 if v_org is null then raise exception 'Only organization owner/admin can invite staff'; end if;
 if p_app_role not in ('director','gen_producer','admin_head','admin','manager','producer','operator','driver','комплектовщик','tech_head','member','viewer','creator') then raise exception 'Invalid application role'; end if;
 if v_actor_role<>'owner' and p_app_role in ('director','gen_producer','admin_head','admin','creator') then raise exception 'Only organization owner can invite privileged administrators'; end if;
 if p_email !~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}$' then raise exception 'Invalid email'; end if;
 v_token := encode(extensions.gen_random_bytes(24),'hex');
 insert into public.production_staff_invites(organization_id,email,legacy_user_id,app_role,token_hash,created_by)
 values(v_org,lower(trim(p_email)),nullif(trim(p_legacy_user_id),''),p_app_role,encode(extensions.digest(v_token,'sha256'),'hex'),auth.uid());
 return v_token;
end;
$$;
revoke all on function public.create_staff_invite(text,text,text) from public,anon;
grant execute on function public.create_staff_invite(text,text,text) to authenticated;

-- A claimed creator invitation gets application admin membership so protected
-- production data remains accessible under the existing organization RLS model.
create or replace function public.claim_staff_invite(p_token text)
returns jsonb language plpgsql security definer set search_path = ''
as $$
declare
  v_inv public.production_staff_invites%rowtype;
  v_email text;
  v_org_role text;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;
  select lower(email) into v_email from auth.users where id=auth.uid();
  select * into v_inv
  from public.production_staff_invites
  where token_hash=encode(extensions.digest(p_token,'sha256'),'hex')
    and lower(email)=v_email and claimed_at is null and expires_at>now()
  for update;
  if not found then raise exception 'Invitation is invalid, expired, or belongs to another email'; end if;
  v_org_role := case
    when v_inv.app_role in ('director','gen_producer','admin_head','admin','creator') then 'admin'
    when v_inv.app_role='producer' then 'producer'
    when v_inv.app_role in ('manager','member') then 'member'
    else 'viewer'
  end;
  insert into public.organization_members(organization_id,user_id,role)
  values(v_inv.organization_id,auth.uid(),v_org_role)
  on conflict do nothing;
  insert into public.profiles(id,display_name,app_role,legacy_user_id)
  values(auth.uid(),coalesce(v_email,''),v_inv.app_role,v_inv.legacy_user_id)
  on conflict(id) do update set app_role=excluded.app_role,legacy_user_id=excluded.legacy_user_id;
  update public.production_staff_invites set claimed_by=auth.uid(),claimed_at=now() where id=v_inv.id;
  return jsonb_build_object('organization_id',v_inv.organization_id,'app_role',v_inv.app_role,'legacy_user_id',v_inv.legacy_user_id);
end;
$$;
revoke all on function public.claim_staff_invite(text) from public,anon;
grant execute on function public.claim_staff_invite(text) to authenticated;

-- Persist application-role changes for registered staff. Only organization owners
-- can assign privileged application roles, including the system creator role.
create or replace function public.update_staff_app_role(p_target text,p_app_role text)
returns boolean language plpgsql security definer set search_path = ''
as $$
declare v_org uuid; v_actor_role text; v_target_id uuid; v_target_org_role text; v_new_org_role text;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if p_app_role not in ('director','gen_producer','admin_head','admin','manager','producer','operator','driver','комплектовщик','tech_head','member','viewer','creator') then raise exception 'Invalid application role'; end if;
 select organization_id,role into v_org,v_actor_role from public.organization_members
 where user_id=auth.uid() order by created_at limit 1;
 if v_org is null or v_actor_role not in ('owner','admin') then raise exception 'Only organization owner/admin can change staff roles'; end if;
 if p_app_role in ('director','gen_producer','admin_head','admin','creator') and v_actor_role<>'owner' then raise exception 'Only organization owner can assign privileged roles'; end if;
 select p.id,m.role into v_target_id,v_target_org_role
 from public.profiles p join public.organization_members m on m.user_id=p.id
 where m.organization_id=v_org and (p.id::text=p_target or p.legacy_user_id=p_target)
 limit 1;
 if v_target_id is null then raise exception 'Registered staff profile not found in this organization'; end if;
 if v_target_org_role='owner' and v_target_id<>(select auth.uid()) then raise exception 'Cannot change another organization owner role'; end if;
 if v_target_org_role='admin' and v_actor_role<>'owner' then raise exception 'Only organization owner can change an administrator role'; end if;
 v_new_org_role:=case when p_app_role in ('director','gen_producer','admin_head','admin','creator') then 'admin' when p_app_role='producer' then 'producer' when p_app_role in ('manager','member') then 'member' else 'viewer' end;
 update public.profiles set app_role=p_app_role where id=v_target_id;
 update public.organization_members set role=v_new_org_role where organization_id=v_org and user_id=v_target_id and role<>'owner';
 return true;
end;
$$;
revoke all on function public.update_staff_app_role(text,text) from public,anon;
grant execute on function public.update_staff_app_role(text,text) to authenticated;
