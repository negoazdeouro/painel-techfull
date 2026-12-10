# Painel do vendedor — Tech Full

Painel interno da **Tech Full** para acompanhar os pedidos de orçamento que chegam pelo site
([negoazdeouro.github.io/techfull](https://negoazdeouro.github.io/techfull/)).

- Painel: <https://negoazdeouro.github.io/painel-techfull/>
- Um único arquivo (`index.html`), sem bibliotecas: HTML + CSS + JS embutidos.
- Os pedidos ficam num banco **Supabase** (plano grátis), com dois modos:
  **Local** (neste navegador) e **Nuvem** (Supabase). O modo aparece no topo do painel.

## O que ele faz

- Senha no primeiro acesso (PBKDF2/SHA-256, 200 mil iterações), sessão de 8 horas,
  trocar senha, sair e bloqueio de 60 segundos após 5 erros.
- Lista de pedidos com protocolo, data, nome, WhatsApp, modelo, defeito e status.
- Busca, filtros (Novo, Em análise, Aprovado, Concluído, Cancelado), contadores.
- Detalhe completo, mudança de status, inclusão manual, exclusão com confirmação.
- Exportar CSV e importar CSV/JSON.
- Tela **Conectar banco** para colar a URL e a chave anon do Supabase, com teste de conexão.

## Como colocar no ar (3 passos)

1. **Crie a conta e o projeto** em <https://supabase.com> (o plano grátis serve).
2. No projeto, abra **SQL Editor**, cole todo o conteúdo de [`schema.sql`](schema.sql) e clique em **Run**.
   Depois crie o login do vendedor em **Authentication → Users → Add user**
   (e-mail + senha, marque "Auto Confirm User").
3. Em **Project Settings → API**, copie a **Project URL** e a chave **anon public**.
   Abra o painel, clique em **Conectar banco**, escolha **Supabase (nuvem)**, cole os dois
   valores, informe o e-mail e a senha do vendedor e clique em **Testar conexão** → **Salvar e usar**.

Depois disso o site e o painel falam com o mesmo banco: todo pedido enviado na home aparece
no painel, em qualquer aparelho.

### Ligar o formulário do site

No repositório do site ([`techfull`](https://github.com/negoazdeouro/techfull)), o bloco de
configuração fica no topo do `app.js` (e no `index.html` publicado):

```js
var TF_DB = {
  url: "https://seuprojeto.supabase.co",
  anonKey: "eyJhbGciOiJIUzI1NiIsInR5cCI6...",
  tabela: "pedidos"
};
```

Com os dois campos preenchidos, o formulário grava pela função `criar_pedido` (que devolve o
protocolo `TF-0001` gerado pelo banco). Enquanto estiverem vazios, ele continua funcionando no
modo atual, guardando o pedido no navegador.

## Banco de dados

`schema.sql` cria:

- tabela `pedidos` (`id`, `protocolo`, `criado_em`, `nome`, `whatsapp`, `modelo`, `defeito`,
  `servico`, `status`, `origem`);
- sequência `pedidos_protocolo_seq` e protocolo padrão `TF-0001`;
- RLS ligada: **insert** liberado para `anon` (o site grava), **select/update/delete** só para
  usuário autenticado (o vendedor logado);
- função `criar_pedido(...)` (`security definer`) que insere e devolve o protocolo — é o que o
  site chama, porque o visitante não tem permissão de leitura.

## Modo local

Sem banco conectado, o painel guarda os pedidos no próprio navegador (IndexedDB, com fallback
para `localStorage`). Na mesma máquina, os pedidos enviados pela home são importados
automaticamente para o painel (mesma origem `negoazdeouro.github.io`).

## Arquivos

- `index.html` — o painel completo (é o que o GitHub Pages publica).
- `schema.sql` — banco, políticas e função do Supabase.
