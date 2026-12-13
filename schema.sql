-- ============================================================================
--  Tech Full — banco de pedidos (Supabase / PostgreSQL)
--  Rode este arquivo inteiro no SQL Editor do seu projeto Supabase.
--  Pode rodar mais de uma vez: nada é apagado e nada quebra.
-- ============================================================================

-- 1. Extensão para gerar UUID (já vem habilitada no Supabase)
create extension if not exists pgcrypto;

-- 2. Sequência do protocolo (TF-0001, TF-0002, ...)
create sequence if not exists public.pedidos_protocolo_seq
  start with 1
  increment by 1;

-- 3. Tabela de pedidos
create table if not exists public.pedidos (
  id          uuid primary key default gen_random_uuid(),
  protocolo   text unique,
  criado_em   timestamptz not null default now(),
  nome        text not null,
  whatsapp    text not null,
  modelo      text not null,
  defeito     text,
  servico     text,
  status      text not null default 'novo'
              check (status in ('novo', 'analise', 'aprovado', 'concluido', 'cancelado')),
  origem      text not null default 'site'
);

-- Protocolo gerado pelo banco, no formato TF-0001
alter table public.pedidos
  alter column protocolo
  set default ('TF-' || lpad(nextval('public.pedidos_protocolo_seq')::text, 4, '0'));

create index if not exists pedidos_criado_em_idx on public.pedidos (criado_em desc);
create index if not exists pedidos_status_idx    on public.pedidos (status);

-- 4. RLS ligada
alter table public.pedidos enable row level security;

-- privilégios básicos
grant usage on schema public to anon, authenticated;
grant insert on public.pedidos to anon, authenticated;
grant select, update, delete on public.pedidos to authenticated;
grant usage, select on sequence public.pedidos_protocolo_seq to anon, authenticated;

-- visita do site: só INSERE (nada de ler pedidos dos outros)
drop policy if exists "site cria pedido" on public.pedidos;
create policy "site cria pedido"
  on public.pedidos
  for insert
  to anon
  with check (true);

-- vendedor: só a conta do dono lê, atualiza e exclui
-- (qualquer outra conta criada no projeto fica sem acesso aos pedidos)
drop policy if exists "painel le pedidos" on public.pedidos;
create policy "painel le pedidos"
  on public.pedidos
  for select
  to authenticated
  using (lower(auth.jwt() ->> 'email') = 'jc4109587@gmail.com');

drop policy if exists "painel atualiza pedidos" on public.pedidos;
create policy "painel atualiza pedidos"
  on public.pedidos
  for update
  to authenticated
  using (lower(auth.jwt() ->> 'email') = 'jc4109587@gmail.com')
  with check (lower(auth.jwt() ->> 'email') = 'jc4109587@gmail.com');

drop policy if exists "painel exclui pedidos" on public.pedidos;
create policy "painel exclui pedidos"
  on public.pedidos
  for delete
  to authenticated
  using (lower(auth.jwt() ->> 'email') = 'jc4109587@gmail.com');

-- 5. Função usada pelo formulário do site
--    O visitante não pode LER a tabela, então o insert devolve o protocolo por
--    esta função (security definer): o site grava e recebe "TF-0007" de volta.
create or replace function public.criar_pedido(
  p_nome     text,
  p_whatsapp text,
  p_modelo   text,
  p_defeito  text default null,
  p_servico  text default null,
  p_origem   text default 'site'
)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_protocolo text;
begin
  if coalesce(trim(p_nome), '') = '' or coalesce(trim(p_whatsapp), '') = '' or coalesce(trim(p_modelo), '') = '' then
    raise exception 'nome, whatsapp e modelo são obrigatórios';
  end if;

  insert into public.pedidos (nome, whatsapp, modelo, defeito, servico, status, origem)
  values (trim(p_nome), trim(p_whatsapp), trim(p_modelo), p_defeito, p_servico, 'novo', coalesce(p_origem, 'site'))
  returning protocolo into v_protocolo;

  return v_protocolo;
end;
$$;

revoke all on function public.criar_pedido(text, text, text, text, text, text) from public;
grant execute on function public.criar_pedido(text, text, text, text, text, text) to anon, authenticated;

-- ============================================================================
--  Conferência rápida (pode apagar estas linhas depois de rodar):
--    select * from public.pedidos order by criado_em desc limit 10;
--    select public.criar_pedido('Teste', '(21) 90000-0000', 'iPhone 13', 'Tela', 'tela');
-- ============================================================================
