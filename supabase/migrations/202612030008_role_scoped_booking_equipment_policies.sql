-- Restrict bookings, equipment, chat edits and notification writes to the correct roles.
create or replace function private.can_manage_bookings(p_org_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin','producer'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.app_role in ('manager','producer','director','gen_producer','admin','admin_head'))
$$;
create or replace function private.can_manage_equipment(p_org_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin','producer'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.app_role in ('tech_head','комплектовщик'))
$$;
revoke all on function private.can_manage_bookings(uuid) from public;
revoke all on function private.can_manage_equipment(uuid) from public;
grant execute on function private.can_manage_bookings(uuid) to authenticated;
grant execute on function private.can_manage_equipment(uuid) to authenticated;

drop policy if exists production_bookings_insert_members on public.production_bookings;
create policy production_bookings_insert_authorized on public.production_bookings
for insert to authenticated with check (private.can_manage_bookings(organization_id));
drop policy if exists production_bookings_update_members on public.production_bookings;
create policy production_bookings_update_authorized on public.production_bookings
for update to authenticated using (private.can_manage_bookings(organization_id))
with check (private.can_manage_bookings(organization_id));

drop policy if exists production_equipment_insert_members on public.production_equipment;
create policy production_equipment_insert_authorized on public.production_equipment
for insert to authenticated with check (private.can_manage_equipment(organization_id));
drop policy if exists production_equipment_update_members on public.production_equipment;
create policy production_equipment_update_authorized on public.production_equipment
for update to authenticated using (private.can_manage_equipment(organization_id))
with check (private.can_manage_equipment(organization_id));

drop policy if exists production_chat_messages_update_members on public.production_chat_messages;
create policy production_chat_messages_update_sender on public.production_chat_messages
for update to authenticated using (
 private.has_org_role(organization_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id=sender_legacy_id)
) with check (
 private.has_org_role(organization_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id=sender_legacy_id)
);

drop policy if exists production_notifications_insert_members on public.production_notifications;
create policy production_notifications_insert_admins on public.production_notifications
for insert to authenticated with check (private.has_org_role(organization_id,array['owner','admin']));
drop policy if exists production_notifications_update_members on public.production_notifications;
create policy production_notifications_update_recipient on public.production_notifications
for update to authenticated using (
 private.has_org_role(organization_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id=recipient_legacy_id)
) with check (
 private.has_org_role(organization_id,array['owner','admin'])
 or exists(select 1 from public.profiles p where p.id=(select auth.uid()) and p.legacy_user_id=recipient_legacy_id)
);
