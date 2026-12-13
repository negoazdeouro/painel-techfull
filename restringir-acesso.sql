-- Tech Full — liberar os pedidos só para a sua conta de vendedor
-- Cole isto no SQL Editor do Supabase e clique em Run. Pode rodar quantas vezes quiser.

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
