
drop policy if exists "admins update organization members" on public.organization_members;
create policy "admins update organization members" on public.organization_members
for update to authenticated
using (
  private.has_org_role(organization_id, array['owner'])
  or (
    private.has_org_role(organization_id, array['admin'])
    and role in ('producer','member','viewer')
  )
)
with check (private.can_assign_org_role(organization_id, role));
