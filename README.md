# MiraFriends Shared Server 1.0

Backend compartilhado para MiraFriends, Mira DM e futuro site de download.

## O que esta base entrega
- API REST para cadastro, login, perfil básico, publicações e denúncias.
- API administrativa inicial do Mira DM: visão geral, fila de denúncias, usuários e auditoria.
- Canal WebSocket `/signal` para sinalização P2P.
- SQLite persistente; configure `DATABASE_PATH` em disco persistente no provedor.
- Proteções iniciais: hash de senha, JWT, Helmet, CORS configurável e limite de requisições.

## Requisitos
- Node.js 20 ou superior (Node 22 recomendado).
- npm.
- Disco persistente no deploy.

## Executar localmente
1. Copie `.env.example` para `.env`.
2. Gere um segredo aleatório longo para `JWT_SECRET`.
3. Configure `ADMIN_EMAIL` e `ADMIN_PASSWORD` (mínimo 14 caracteres).
4. Execute `npm install`.
5. Execute `npm start`.
6. Verifique `http://localhost:3000/api/health`.

## Deploy no Render
1. Envie esta pasta para um repositório Git.
2. Crie um Web Service apontando para o repositório.
3. Use `npm install` e `npm start`.
4. Configure o disco persistente em `/var/data`.
5. Defina `DATABASE_PATH=/var/data/mirafriends.sqlite`.
6. Defina `ADMIN_EMAIL`, `ADMIN_PASSWORD` forte e `CORS_ORIGINS` com os domínios reais.
7. Não publique `.env` nem compartilhe o token administrativo.

O `render.yaml` serve como ponto de partida; revise plano, disco e variáveis no painel do provedor antes de publicar.

## Rotas principais
- `GET /api/health`
- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/me` (Bearer token)
- `GET /api/posts`
- `POST /api/posts` (Bearer token)
- `POST /api/reports` (Bearer token)
- `GET /api/admin/overview` (admin)
- `GET /api/admin/reports?status=pending` (admin)
- `POST /api/admin/reports/:id/decision` (admin)
- `GET /api/admin/users` (admin)
- `POST /api/admin/users/:id/status` (admin)
- `GET /api/admin/audit` (admin)
- `WS /signal` (sinalização P2P)

## Importante antes de produção
Esta é uma fundação funcional, não um backend pronto para abrir ao público sem revisão. Ainda precisam ser integrados os clientes Android/Web, testes de carga e segurança, recuperação de conta, verificação de e-mail, políticas de privacidade/termos, moderação automatizada real, upload seguro de mídia, permissões mais granulares e testes completos de WebRTC.

Denúncias de mensagens privadas não concedem acesso geral às conversas: esta base guarda apenas a denúncia e os detalhes enviados pelo denunciante. Não existe rota para administradores lerem caixas de entrada privadas.

Não armazene dados sensíveis sem necessidade e não use estatísticas para identificar pessoas individualmente.
