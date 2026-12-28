# API de Autenticação com JWT

API de cadastro e login em **Node.js puro, sem nenhuma dependência externa** — só os módulos nativos `node:http` e `node:crypto`. Feita para mostrar como autenticação funciona por dentro, sem esconder nada atrás de biblioteca.

## O que ela faz

| Rota | Descrição |
| --- | --- |
| `POST /cadastro` | Cria conta com nome, e-mail e senha (mínimo 8 caracteres) |
| `POST /login` | Confere e-mail/senha e devolve um token JWT válido por 1 hora |
| `GET /perfil` | Rota protegida: só responde com `Authorization: Bearer <token>` válido |

## Decisões de segurança

- **Senha nunca é guardada em texto puro**: é salva como hash `scrypt` com salt aleatório por usuário, então duas contas com a mesma senha têm hashes diferentes.
- **Comparação em tempo constante** (`crypto.timingSafeEqual`) na senha e na assinatura do token, para não vazar informação pelo tempo de resposta.
- **Token JWT (HS256)** assinado com HMAC-SHA256, com `iat` e `exp`; token adulterado, com segredo errado ou expirado é recusado.
- **Login não revela cadastro**: e-mail inexistente e senha errada retornam o mesmo erro 401.
- O hash da senha nunca aparece em nenhuma resposta da API.

## Como rodar

Requer Node.js 18 ou mais novo. Não precisa instalar nada:

```bash
npm start        # sobe em http://localhost:3000
npm test         # roda os testes (runner nativo do Node)
```

Em produção, defina o segredo do token por variável de ambiente:

```bash
JWT_SECRET=um-segredo-longo-e-aleatorio npm start
```

## Testando na mão

```bash
# 1. Cadastra
curl -X POST http://localhost:3000/cadastro \
  -H 'Content-Type: application/json' \
  -d '{"nome":"Paulo","email":"paulo@exemplo.com","senha":"senha-forte-123"}'

# 2. Faz login e pega o token
curl -X POST http://localhost:3000/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"paulo@exemplo.com","senha":"senha-forte-123"}'

# 3. Acessa a rota protegida
curl http://localhost:3000/perfil -H 'Authorization: Bearer COLE_O_TOKEN_AQUI'
```

## Limitações (de propósito, para estudo)

- Usuários ficam **em memória**: reiniciar o servidor apaga as contas. O próximo passo natural é trocar o `Map` por um banco de dados (SQLite/Postgres) sem mudar as rotas.
- Sem refresh token, recuperação de senha ou limite de tentativas de login — são as evoluções seguintes.

## Estrutura

```
src/auth.js     hash de senha (scrypt) e geração/verificação do JWT
src/app.js      rotas HTTP: cadastro, login e perfil protegido
src/server.js   ponto de entrada (porta via variável PORT)
test/auth.test.js  testes de senha, token e do fluxo completo da API
```

Feito por [Paulo Geovany da Silva Júnior](https://github.com/paulodev-tech).
