create schema if not exists private;

-- Invite list: only these emails can create a profile while testing
create table public.invites (email text primary key);

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  name text not null check (char_length(name) between 1 and 40),
  age int not null check (age between 18 and 99),
  interests text[] not null check (cardinality(interests) between 3 and 12),
  availability text not null check (char_length(availability) <= 40),
  budget text not null check (char_length(budget) <= 40),
  friend_type text not null check (char_length(friend_type) <= 40),
  lgbtq boolean not null default false,
  waiting boolean not null default false,
  created_at timestamptz not null default now()
);
create table public.groups (
  id uuid primary key default gen_random_uuid(),
  plans jsonb not null,
  created_at timestamptz not null default now()
);
create table public.group_members (
  user_id uuid primary key references public.profiles on delete cascade,
  group_id uuid not null references public.groups on delete cascade
);
create table public.votes (
  user_id uuid primary key references public.group_members on delete cascade,
  group_id uuid not null references public.groups on delete cascade,
  choice int not null check (choice between 0 and 2)
);
create table public.messages (
  id bigint generated always as identity primary key,
  group_id uuid not null references public.groups on delete cascade,
  user_id uuid not null references public.profiles on delete cascade,
  body text not null check (char_length(body) between 1 and 1000),
  created_at timestamptz not null default now()
);
create table public.blocks (
  blocker uuid not null references public.profiles on delete cascade,
  blocked uuid not null references public.profiles on delete cascade,
  primary key (blocker, blocked)
);
-- No cascade on reported: a report stays even if the account is deleted
create table public.reports (
  id bigint generated always as identity primary key,
  reporter uuid not null,
  reported uuid not null,
  reason text not null check (char_length(reason) between 1 and 100),
  details text check (char_length(details) <= 1000),
  created_at timestamptz not null default now()
);

create function private.my_group() returns uuid language sql stable security definer set search_path = '' as
$$ select group_id from public.group_members where user_id = auth.uid() $$;
create function private.is_invited() returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.invites where lower(email) = lower(auth.jwt()->>'email')) $$;
create function private.is_blocked(other uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.blocks where (blocker = auth.uid() and blocked = other) or (blocker = other and blocked = auth.uid())) $$;
grant usage on schema private to authenticated;

alter table public.invites enable row level security;
alter table public.profiles enable row level security;
alter table public.groups enable row level security;
alter table public.group_members enable row level security;
alter table public.votes enable row level security;
alter table public.messages enable row level security;
alter table public.blocks enable row level security;
alter table public.reports enable row level security;

create policy own_select on public.profiles for select to authenticated using (id = auth.uid());
create policy own_insert on public.profiles for insert to authenticated with check (id = auth.uid() and private.is_invited());
create policy own_update on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy group_read on public.groups for select to authenticated using (id = private.my_group());
create policy members_read on public.group_members for select to authenticated using (group_id = private.my_group());
create policy votes_read on public.votes for select to authenticated using (group_id = private.my_group());
create policy votes_insert on public.votes for insert to authenticated with check (user_id = auth.uid() and group_id = private.my_group());
create policy votes_update on public.votes for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid() and group_id = private.my_group());
create policy messages_read on public.messages for select to authenticated using (group_id = private.my_group() and not private.is_blocked(user_id));
create policy messages_insert on public.messages for insert to authenticated with check (user_id = auth.uid() and group_id = private.my_group());
create policy blocks_read on public.blocks for select to authenticated using (blocker = auth.uid());
create policy blocks_insert on public.blocks for insert to authenticated with check (blocker = auth.uid());
create policy reports_insert on public.reports for insert to authenticated with check (reporter = auth.uid());

create function public.find_group() returns text language plpgsql security definer set search_path = '' as $$
declare
  me public.profiles;
  picked uuid[] := '{}';
  cand record;
  gid uuid;
  plan_list jsonb;
begin
  perform pg_advisory_xact_lock(4242);
  select * into me from public.profiles where id = auth.uid();
  if me.id is null then raise exception 'Create your profile first'; end if;
  if exists (select 1 from public.group_members where user_id = me.id) then return 'matched'; end if;
  update public.profiles set waiting = true where id = me.id;

  for cand in
    select p.id from public.profiles p
    where p.id <> me.id and p.waiting and p.lgbtq = me.lgbtq
      and not exists (select 1 from public.group_members g where g.user_id = p.id)
    order by (select count(*) from unnest(p.interests) i where i = any(me.interests)) * 3
      + (p.availability = me.availability)::int * 4
      + (p.budget = me.budget)::int * 2
      + (p.friend_type = me.friend_type)::int * 5
      - abs(p.age - me.age) * 0.2 desc
  loop
    exit when cardinality(picked) = 3;
    -- nobody in the group may have blocked anyone else in it
    continue when exists (select 1 from public.blocks b where
      (b.blocker = cand.id and b.blocked = any(picked || me.id)) or
      (b.blocked = cand.id and b.blocker = any(picked || me.id)));
    picked := picked || cand.id;
  end loop;

  if cardinality(picked) < 3 then return 'waiting'; end if;
  picked := picked || me.id;

  select jsonb_agg(jsonb_build_object('name', t.name, 'budget', t.budget) order by t.score desc) into plan_list from (
    select a.name, a.budget,
      (select count(*) from public.profiles p, unnest(p.interests) i where p.id = any(picked) and i = any(a.tags))
      + (a.budget = me.budget)::int * 2 as score
    from (values
      ('Dessert crawl, city centre', array['Cooking','Coffee','Dancing'], 'Medium'),
      ('Bouldering session', array['Bouldering','Hiking','Running'], 'Medium'),
      ('Board game cafe night', array['Board games','Coffee','Reading'], 'Low'),
      ('Karaoke evening', array['Karaoke','Live music','Dancing'], 'Medium'),
      ('Museum and coffee', array['Museums','Photography','Coffee'], 'Low'),
      ('Live music night', array['Live music','Dancing','Karaoke'], 'Higher'),
      ('Picnic in the park', array['Reading','Coffee','Photography'], 'Low')
    ) as a(name, tags, budget)
    order by score desc limit 3
  ) t;

  insert into public.groups (plans) values (plan_list) returning id into gid;
  insert into public.group_members (user_id, group_id) select u, gid from unnest(picked) u;
  update public.profiles set waiting = false where id = any(picked);
  return 'matched';
end $$;

create function public.my_group_members() returns table (id uuid, name text, age int, friend_type text, interests text[])
language sql stable security definer set search_path = '' as $$
  select p.id, p.name, p.age, p.friend_type, p.interests
  from public.group_members g join public.profiles p on p.id = g.user_id
  where g.group_id = private.my_group() and p.id <> auth.uid() and not private.is_blocked(p.id)
$$;

create function public.leave_group() returns void language sql security definer set search_path = '' as
$$ delete from public.group_members where user_id = auth.uid() $$;

create function public.delete_account() returns void language sql security definer set search_path = '' as
$$ delete from auth.users where id = auth.uid() $$;

revoke execute on function public.find_group(), public.my_group_members(), public.leave_group(), public.delete_account() from public, anon;
grant execute on function public.find_group(), public.my_group_members(), public.leave_group(), public.delete_account() to authenticated;

-- Add testers: insert into public.invites (email) values ('friend@example.com');

-- Personality (added 29 Dec 2026)
alter table public.profiles add column personality text[] not null default '{}' check (cardinality(personality) <= 10);
-- Also applied: my_group_members() returns personality, and find_group() scores shared traits x2
-- (see the add_personality migration in Supabase).
-- strict_age_and_personality: in find_group(), every pair in a group must be within 3 years and share a personality trait.

-- 2 Jan 2027: voting removed. find_group now stores one random plan matching shared interests (migration one_random_plan).
