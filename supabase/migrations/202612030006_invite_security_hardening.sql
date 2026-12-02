-- Final hardening for staff invitations and exposed invite table.
revoke all on function public.create_staff_invite(text,text,text) from public,anon;
grant execute on function public.create_staff_invite(text,text,text) to authenticated;
drop policy if exists production_staff_invites_deny_api on public.production_staff_invites;
create policy production_staff_invites_deny_api on public.production_staff_invites
for all to anon, authenticated using (false) with check (false);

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
 if p_app_role not in ('director','gen_producer','admin_head','admin','manager','producer','operator','driver','member','viewer') then raise exception 'Invalid application role'; end if;
 if v_actor_role='admin' and p_app_role in ('director','gen_producer','admin_head','admin') then raise exception 'Only organization owner can invite privileged administrators'; end if;
 if p_email !~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$' then raise exception 'Invalid email'; end if;
 v_token := encode(extensions.gen_random_bytes(24),'hex');
 insert into public.production_staff_invites(organization_id,email,legacy_user_id,app_role,token_hash,created_by)
 values(v_org,lower(trim(p_email)),nullif(trim(p_legacy_user_id),''),p_app_role,encode(extensions.digest(v_token,'sha256'),'hex'),auth.uid());
 return v_token;
end;
$$;