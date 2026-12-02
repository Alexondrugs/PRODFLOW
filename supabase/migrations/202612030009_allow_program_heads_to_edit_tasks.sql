-- Allow confirmed program heads to edit tasks in their program.
create or replace function private.can_edit_production_task(p_org_id uuid,p_assignee text,p_assigned_by text)
returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin','producer'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id in (p_assignee,p_assigned_by))
 or exists(
   select 1 from public.production_program_members m
   join public.profiles p on p.id=(select auth.uid())
   where m.organization_id=p_org_id and m.user_legacy_id=p.legacy_user_id
     and m.status='confirmed' and m.position='руководитель'
     and m.payload->>'programId' in (
       select pt.program_legacy_id from public.production_tasks pt
       where pt.organization_id=p_org_id
         and pt.assignee_legacy_id=p_assignee
         and pt.assigned_by_legacy_id=p_assigned_by
     )
 );
$$;
revoke all on function private.can_edit_production_task(uuid,text,text) from public;
grant execute on function private.can_edit_production_task(uuid,text,text) to authenticated;
