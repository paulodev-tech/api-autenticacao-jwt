# API de Autenticação com JWT

API de cadastro e login em **Node.js puro, sem nenhuma dependência externa** — só os módulos nativos `node:http` e `node:crypto`. Feita para mostrar como autenticação funciona por dentro, sem esconder nada atrás de biblioteca.

## O que ela faz

| Rota | Descrição |
| --- | --- |
| `POST /cadastro` | Cria conta com nome, e-mail e senha (mínimo 8 caracteres) |
| `POST /login` | Confere e-mail/senha e devolve um token JWT válido por 1 hora + um refresh token válido por 7 dias |
| `POST /refresh` | Troca o refresh token por um par novo (acesso + refresh), sem pedir a senha; cada refresh só vale uma vez (rotação) |
| `POST /logout` | Revoga o token apresentado na hora; se o corpo trouxer o `refreshToken`, a sessão inteira é revogada |
| `POST /alterar-senha` | Troca a senha (exige token válido e a senha atual), revoga todos os tokens e refresh emitidos antes da troca e devolve um par novo para a sessão atual |
| `GET /perfil` | Rota protegida: só responde com `Authorization: Bearer <token>` válido |

## Decisões de segurança

- **Senha nunca é guardada em texto puro**: é salva como hash `scrypt` com salt aleatório por usuário, então duas contas com a mesma senha têm hashes diferentes.
- **Comparação em tempo constante** (`crypto.timingSafeEqual`) na senha e na assinatura do token, para não vazar informação pelo tempo de resposta.
- **Token JWT (HS256)** assinado com HMAC-SHA256, com `iat` e `exp`; token adulterado, com segredo errado ou expirado é recusado.
- **Login não revela cadastro**: e-mail inexistente e senha errada retornam o mesmo erro 401.
- **Proteção contra força bruta no login**: após 5 tentativas falhas dentro de 15 minutos (contando por e-mail e por IP), novas tentativas retornam **429** com header `Retry-After` indicando quantos segundos esperar. E-mails inexistentes também contam e são bloqueados, para o bloqueio não revelar quais e-mails estão cadastrados. Um login com sucesso zera o contador, e tentativas já bloqueadas não estendem o bloqueio.
- **Logout revoga o token de verdade**: cada token carrega um `jti` único; no logout, esse `jti` entra numa lista de revogados e o token passa a ser recusado imediatamente, sem esperar a expiração de 1 hora. A entrada é descartada quando o token expiraria de qualquer forma, então a lista não cresce sem limite. Um novo login gera outro token, que funciona normalmente.
- **Troca de senha revoga as outras sessões**: `POST /alterar-senha` exige token válido **e** a senha atual correta (um token roubado, sozinho, não troca a senha), recusa nova senha com menos de 8 caracteres ou igual à atual e, ao trocar, incrementa a versão gravada em cada token do usuário — todos os tokens emitidos antes da troca deixam de ser aceitos na hora, então nos outros dispositivos é preciso logar de novo, já com a senha nova. A resposta traz um token novo para a sessão atual continuar logada.
- **Refresh token com rotação e detecção de reuso**: o login também devolve um refresh token opaco (32 bytes aleatórios, válido por 7 dias) para renovar a sessão em `POST /refresh` sem digitar a senha de novo. Só o hash SHA-256 dele é guardado, então vazar o armazenamento não entrega refresh válido. Cada refresh só pode ser usado uma vez: ao renovar, o apresentado é queimado e um novo é emitido. Se um refresh já usado reaparecer, é sinal de roubo — a família inteira (todos os refresh daquele login) é revogada e é preciso logar de novo. Logout com o `refreshToken` no corpo e troca de senha também revogam os refresh envolvidos.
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

O limite de tentativas de login também é configurável por variável de ambiente (valores inválidos caem no padrão, para a proteção nunca ficar desligada por engano):

| Variável | Padrão | Significado |
| --- | --- | --- |
| `LOGIN_MAX_TENTATIVAS` | `5` | Falhas permitidas dentro da janela antes do bloqueio (429) |
| `LOGIN_JANELA_MINUTOS` | `15` | Tamanho da janela deslizante, em minutos |

```bash
LOGIN_MAX_TENTATIVAS=5 LOGIN_JANELA_MINUTOS=15 npm start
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

# 4. Faz logout: o token é revogado e o passo 3 passa a retornar 401
curl -X POST http://localhost:3000/logout -H 'Authorization: Bearer SEU_TOKEN'

# 5. Troca a senha (com um token válido): tokens anteriores são revogados
#    e a resposta traz um token novo para continuar usando
curl -X POST http://localhost:3000/alterar-senha \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer SEU_TOKEN' \
  -d '{"senhaAtual":"senha-forte-123","novaSenha":"outra-senha-forte-456"}'

# 6. Renova a sessão com o refresh token do login (sem senha);
#    o refresh usado é queimado e a resposta traz um novo
curl -X POST http://localhost:3000/refresh \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken":"<refresh-token-do-login>"}'
```

## Limitações (de propósito, para estudo)

- Usuários ficam **em memória**: reiniciar o servidor apaga as contas. O próximo passo natural é trocar o `Map` por um banco de dados (SQLite/Postgres) sem mudar as rotas.
- O contador de tentativas de login, a lista de tokens revogados e os refresh tokens também ficam em memória: reiniciar o servidor zera os bloqueios, esquece as revogações (um token revogado voltaria a valer até expirar) e invalida os refresh (é preciso logar de novo) e, com várias instâncias rodando, cada uma contaria separado — em produção, o passo seguinte é um armazenamento compartilhado (ex.: Redis).
- Sem recuperação de senha — é a evolução seguinte.

## Estrutura

```
src/auth.js     hash de senha (scrypt), geração/verificação do JWT, limitador de tentativas de login, revogador de tokens e gerenciador de refresh (rotação + detecção de reuso)
src/app.js      rotas HTTP: cadastro, login (com limite de tentativas), refresh (rotação), logout (revoga token e refresh), troca de senha (revoga os tokens anteriores) e perfil protegido
src/server.js   ponto de entrada (porta via variável PORT)
test/auth.test.js  testes de senha, token, limitador, revogação, refresh e do fluxo completo da API (26 testes)
```

Feito por [Paulo Geovany da Silva Júnior](https://github.com/paulodev-tech).
