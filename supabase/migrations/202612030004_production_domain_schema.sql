
create table if not exists public.production_programs (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  name text not null,
  slug text,
  description text not null default '',
  status text not null default 'active',
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_program_members (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  program_id uuid not null references public.production_programs(id) on delete cascade,
  user_legacy_id text not null,
  position text not null,
  status text not null default 'pending' check (status in ('pending','confirmed','rejected')),
  payload jsonb not null default '{}'::jsonb,
  unique (program_id, user_legacy_id, position)
);
create table if not exists public.production_pilots (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  name text not null,
  status text not null default 'active',
  manager_legacy_id text,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_tasks (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  program_legacy_id text,
  pilot_legacy_id text,
  title text not null,
  status text not null default 'todo',
  priority text not null default 'medium',
  assignee_legacy_id text,
  assigned_by_legacy_id text,
  due_date date,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_bookings (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  booking_date date not null,
  status text not null default 'draft',
  program_legacy_id text,
  producer_legacy_id text,
  operator_legacy_id text,
  driver_legacy_id text,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_staff (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  display_name text not null,
  role text not null,
  email text,
  phone text,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_equipment (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  name text not null,
  category text,
  status text not null default 'available',
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_chats (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  title text not null,
  chat_type text not null default 'group',
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_chat_messages (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  chat_legacy_id text not null,
  legacy_id text not null,
  sender_legacy_id text not null,
  body text not null,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);
create table if not exists public.production_notifications (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  legacy_id text not null,
  recipient_legacy_id text not null,
  body text not null,
  is_read boolean not null default false,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  unique (organization_id, legacy_id)
);

create index if not exists production_tasks_org_due_idx on public.production_tasks(organization_id,due_date);
create index if not exists production_tasks_assignee_idx on public.production_tasks(organization_id,assignee_legacy_id);
create index if not exists production_bookings_date_idx on public.production_bookings(organization_id,booking_date);
create index if not exists production_messages_chat_idx on public.production_chat_messages(organization_id,chat_legacy_id,created_at);
create index if not exists production_notifications_recipient_idx on public.production_notifications(organization_id,recipient_legacy_id,is_read);

create or replace function private.can_write_production(p_org_id uuid)
returns boolean language sql stable security definer set search_path = ''
as $$
 select private.has_org_role(p_org_id,array['owner','admin','producer','member']);
$$;
revoke all on function private.can_write_production(uuid) from public;
grant execute on function private.can_write_production(uuid) to authenticated;

do $$
declare t text;
begin
 foreach t in array array[
  'production_programs','production_program_members','production_pilots',
  'production_tasks','production_bookings','production_staff',
  'production_equipment','production_chats','production_chat_messages',
  'production_notifications'
 ] loop
  execute format('alter table public.%I enable row level security',t);
  execute format('create policy %I on public.%I for select to authenticated using (private.is_org_member(organization_id))',t||'_read_members',t);
  execute format('create policy %I on public.%I for insert to authenticated with check (private.can_write_production(organization_id))',t||'_insert_members',t);
  execute format('create policy %I on public.%I for update to authenticated using (private.can_write_production(organization_id)) with check (private.can_write_production(organization_id))',t||'_update_members',t);
  execute format('create policy %I on public.%I for delete to authenticated using (private.has_org_role(organization_id,array[''owner'',''admin'']))',t||'_delete_admins',t);
  execute format('grant select,insert,update,delete on public.%I to authenticated',t);
 end loop;
end $$;

create or replace function public.create_initial_organization(org_name text)
returns uuid language plpgsql security definer set search_path = ''
as $$
declare new_org_id uuid;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if exists(select 1 from public.organization_members where user_id=auth.uid()) then
   raise exception 'User already belongs to an organization';
 end if;
 insert into public.organizations(name) values (coalesce(nullif(trim(org_name),''),'PRODFLOW')) returning id into new_org_id;
 insert into public.organization_members(organization_id,user_id,role) values(new_org_id,auth.uid(),'owner');
 insert into public.profiles(id,display_name) values(auth.uid(),coalesce(auth.jwt()->>'email',''))
 on conflict(id) do nothing;
 return new_org_id;
end;
$$;
revoke all on function public.create_initial_organization(text) from public;
grant execute on function public.create_initial_organization(text) to authenticated;
