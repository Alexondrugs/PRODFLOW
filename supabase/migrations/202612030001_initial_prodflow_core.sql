create extension if not exists pgcrypto;

create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  avatar_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.organization_members (
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member' check (role in ('owner','admin','producer','member','viewer')),
  created_at timestamptz not null default now(),
  primary key (organization_id, user_id)
);
create table if not exists public.projects (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  name text not null,
  description text not null default '',
  status text not null default 'active' check (status in ('planning','active','on_hold','completed','archived')),
  start_date date,
  due_date date,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.tasks (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  project_id uuid references public.projects(id) on delete cascade,
  title text not null,
  description text not null default '',
  status text not null default 'todo' check (status in ('todo','in_progress','done','blocked','cancelled')),
  priority text not null default 'normal' check (priority in ('low','normal','high','urgent')),
  assignee_id uuid references auth.users(id) on delete set null,
  created_by uuid references auth.users(id) on delete set null,
  due_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.activity_log (
  id bigint generated always as identity primary key,
  organization_id uuid not null references public.organizations(id) on delete cascade,
  actor_id uuid references auth.users(id) on delete set null,
  entity_type text not null,
  entity_id uuid,
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists organization_members_user_idx on public.organization_members(user_id);
create index if not exists projects_org_status_idx on public.projects(organization_id, status);
create index if not exists tasks_org_status_due_idx on public.tasks(organization_id, status, due_at);
create index if not exists tasks_project_idx on public.tasks(project_id);
create index if not exists tasks_assignee_idx on public.tasks(assignee_id);
create index if not exists activity_log_org_created_idx on public.activity_log(organization_id, created_at desc);

alter table public.organizations enable row level security;
alter table public.profiles enable row level security;
alter table public.organization_members enable row level security;
alter table public.projects enable row level security;
alter table public.tasks enable row level security;
alter table public.activity_log enable row level security;

create policy "members can read their organizations" on public.organizations for select to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = organizations.id and m.user_id = (select auth.uid())));
create policy "users read own profile" on public.profiles for select to authenticated using (id = (select auth.uid()));
create policy "users update own profile" on public.profiles for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "users create own profile" on public.profiles for insert to authenticated with check (id = (select auth.uid()));
create policy "members can read organization membership" on public.organization_members for select to authenticated
using (user_id = (select auth.uid()) or exists (select 1 from public.organization_members own where own.organization_id = organization_members.organization_id and own.user_id = (select auth.uid())));
create policy "members read projects" on public.projects for select to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = projects.organization_id and m.user_id = (select auth.uid())));
create policy "producers create projects" on public.projects for insert to authenticated
with check (exists (select 1 from public.organization_members m where m.organization_id = projects.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer')));
create policy "producers update projects" on public.projects for update to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = projects.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer')))
with check (exists (select 1 from public.organization_members m where m.organization_id = projects.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer')));
create policy "admins delete projects" on public.projects for delete to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = projects.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin')));
create policy "members read tasks" on public.tasks for select to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = tasks.organization_id and m.user_id = (select auth.uid())));
create policy "members create tasks" on public.tasks for insert to authenticated
with check (exists (select 1 from public.organization_members m where m.organization_id = tasks.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer','member')));
create policy "members update tasks" on public.tasks for update to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = tasks.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer','member')))
with check (exists (select 1 from public.organization_members m where m.organization_id = tasks.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin','producer','member')));
create policy "admins delete tasks" on public.tasks for delete to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = tasks.organization_id and m.user_id = (select auth.uid()) and m.role in ('owner','admin')));
create policy "members read activity log" on public.activity_log for select to authenticated
using (exists (select 1 from public.organization_members m where m.organization_id = activity_log.organization_id and m.user_id = (select auth.uid())));
create policy "members add activity log" on public.activity_log for insert to authenticated
with check (actor_id = (select auth.uid()) and exists (select 1 from public.organization_members m where m.organization_id = activity_log.organization_id and m.user_id = (select auth.uid())));

grant select on public.organizations to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select on public.organization_members to authenticated;
grant select, insert, update, delete on public.projects to authenticated;
grant select, insert, update, delete on public.tasks to authenticated;
grant select, insert on public.activity_log to authenticated;
