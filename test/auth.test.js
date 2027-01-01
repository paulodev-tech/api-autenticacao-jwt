'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  hashSenha,
  verificarSenha,
  gerarToken,
  verificarToken,
  criarLimitadorLogin,
  criarRevogadorTokens,
  criarGerenciadorRefresh,
} = require('../src/auth');
const { criarServidor } = require('../src/app');

test('senha certa confere e senha errada não', () => {
  const armazenado = hashSenha('valor-correto-123');
  assert.equal(verificarSenha('valor-correto-123', armazenado), true);
  assert.equal(verificarSenha('valor-errado-123', armazenado), false);
  assert.ok(!armazenado.includes('valor-correto-123'), 'senha não fica em texto puro');
});

test('mesma senha gera hashes diferentes (salt aleatório)', () => {
  assert.notEqual(hashSenha('exemplo-123'), hashSenha('exemplo-123'));
});

test('token válido devolve o payload', () => {
  const token = gerarToken({ sub: '123', nome: 'Paulo' }, 'chave-de-teste');
  const payload = verificarToken(token, 'chave-de-teste');
  assert.equal(payload.sub, '123');
  assert.equal(payload.nome, 'Paulo');
});

test('token adulterado ou com segredo errado é recusado', () => {
  const token = gerarToken({ sub: '123' }, 'chave-de-teste');
  assert.equal(verificarToken(token, 'outra-chave'), null);
  const [cabecalho, , assinatura] = token.split('.');
  const corpoFalso = Buffer.from(JSON.stringify({ sub: '999', exp: 9999999999 })).toString('base64url');
  assert.equal(verificarToken(`${cabecalho}.${corpoFalso}.${assinatura}`, 'chave-de-teste'), null);
});

test('token expirado é recusado', () => {
  const token = gerarToken({ sub: '123' }, 'chave-de-teste', -10);
  assert.equal(verificarToken(token, 'chave-de-teste'), null);
});

// Limitador de tentativas de login (relógio falso: nada de esperar o tempo real)
test('limitador bloqueia após o limite de falhas e informa o tempo de espera', () => {
  let agoraMs = 1_000_000;
  const limitador = criarLimitadorLogin({ maxTentativas: 3, janelaMs: 15 * 60 * 1000, agora: () => agoraMs });
  const chaves = ['email:alguem@exemplo.com', 'ip:203.0.113.10'];

  assert.equal(limitador.verificar(chaves).bloqueado, false);
  limitador.registrarFalha(chaves);
  limitador.registrarFalha(chaves);
  assert.equal(limitador.verificar(chaves).bloqueado, false, 'ainda abaixo do limite');
  limitador.registrarFalha(chaves);

  const resultado = limitador.verificar(chaves);
  assert.equal(resultado.bloqueado, true);
  assert.equal(resultado.retryAfterSegundos, 15 * 60);
});

test('login com sucesso zera o contador de falhas', () => {
  const limitador = criarLimitadorLogin({ maxTentativas: 3, janelaMs: 60_000, agora: () => 0 });
  const chaves = ['email:alguem@exemplo.com'];

  limitador.registrarFalha(chaves);
  limitador.registrarFalha(chaves);
  limitador.registrarSucesso(chaves);
  limitador.registrarFalha(chaves);
  limitador.registrarFalha(chaves);
  assert.equal(limitador.verificar(chaves).bloqueado, false, 'falhas anteriores ao sucesso não contam');
});

test('expiração da janela libera novas tentativas', () => {
  let agoraMs = 0;
  const limitador = criarLimitadorLogin({ maxTentativas: 2, janelaMs: 60_000, agora: () => agoraMs });
  const chaves = ['email:alguem@exemplo.com'];

  limitador.registrarFalha(chaves);
  limitador.registrarFalha(chaves);
  assert.equal(limitador.verificar(chaves).bloqueado, true);

  agoraMs += 30_000;
  assert.equal(limitador.verificar(chaves).retryAfterSegundos, 30);

  agoraMs += 30_001; // falhas saíram da janela deslizante
  assert.equal(limitador.verificar(chaves).bloqueado, false);
});

// Fluxo completo pela API HTTP
let servidor;
let base;

before(async () => {
  servidor = criarServidor();
  await new Promise((resolve) => servidor.listen(0, resolve));
  base = `http://localhost:${servidor.address().port}`;
});

after(() => servidor.close());

async function post(rota, corpo) {
  const res = await fetch(base + rota, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(corpo),
  });
  return { status: res.status, dados: await res.json() };
}

test('fluxo completo: cadastro, login e perfil protegido', async () => {
  const cadastro = await post('/cadastro', {
    nome: 'Paulo',
    email: 'paulo@exemplo.com',
    senha: 'exemplo-forte-123',
  });
  assert.equal(cadastro.status, 201);
  assert.equal(cadastro.dados.email, 'paulo@exemplo.com');
  assert.ok(!('senhaHash' in cadastro.dados), 'hash nunca sai na resposta');

  const duplicado = await post('/cadastro', {
    nome: 'Outro',
    email: 'paulo@exemplo.com',
    senha: 'outro-exemplo-123',
  });
  assert.equal(duplicado.status, 409);

  const senhaErrada = await post('/login', { email: 'paulo@exemplo.com', senha: 'errado-123' });
  assert.equal(senhaErrada.status, 401);

  const login = await post('/login', { email: 'paulo@exemplo.com', senha: 'exemplo-forte-123' });
  assert.equal(login.status, 200);
  assert.ok(login.dados.token);

  const semToken = await fetch(`${base}/perfil`);
  assert.equal(semToken.status, 401);

  const perfil = await fetch(`${base}/perfil`, {
    headers: { Authorization: `Bearer ${login.dados.token}` },
  });
  assert.equal(perfil.status, 200);
  assert.equal((await perfil.json()).nome, 'Paulo');
});

test('cadastro valida e-mail e tamanho da senha', async () => {
  assert.equal((await post('/cadastro', { nome: 'Ana', email: 'invalido', senha: 'exemplo-123' })).status, 400);
  assert.equal((await post('/cadastro', { nome: 'Ana', email: 'ana@exemplo.com', senha: 'curta' })).status, 400);
});

// Proteção contra força bruta pela API HTTP, com servidor e relógio próprios
// para um teste não bloquear o outro (o limite também conta por IP).
async function comServidorLimitado(limitador, executar) {
  const servidorTeste = criarServidor({ limitadorLogin: limitador });
  await new Promise((resolve) => servidorTeste.listen(0, resolve));
  const baseTeste = `http://localhost:${servidorTeste.address().port}`;
  const postTeste = async (rota, corpo) => {
    const res = await fetch(baseTeste + rota, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(corpo),
    });
    return { status: res.status, dados: await res.json(), cabecalhos: res.headers };
  };
  try {
    await executar(postTeste);
  } finally {
    await new Promise((resolve) => {
      servidorTeste.close(resolve);
      servidorTeste.closeAllConnections?.();
    });
  }
}

test('login retorna 429 com Retry-After após o limite de falhas', async () => {
  const limitador = criarLimitadorLogin({ maxTentativas: 3, janelaMs: 15 * 60 * 1000, agora: () => 0 });
  await comServidorLimitado(limitador, async (postTeste) => {
    await postTeste('/cadastro', { nome: 'Bia', email: 'bia@exemplo.com', senha: 'exemplo-forte-123' });
    for (let i = 0; i < 3; i += 1) {
      const falha = await postTeste('/login', { email: 'bia@exemplo.com', senha: 'errado-123' });
      assert.equal(falha.status, 401);
    }
    // Nem a senha certa passa enquanto o bloqueio dura.
    const bloqueado = await postTeste('/login', { email: 'bia@exemplo.com', senha: 'exemplo-forte-123' });
    assert.equal(bloqueado.status, 429);
    assert.equal(bloqueado.cabecalhos.get('retry-after'), '900');
    assert.equal(bloqueado.dados.tenteNovamenteEmSegundos, 900);
    assert.match(bloqueado.dados.erro, /Muitas tentativas de login/);
  });
});

test('e-mail inexistente também é bloqueado, sem revelar cadastro', async () => {
  const limitador = criarLimitadorLogin({ maxTentativas: 3, janelaMs: 60_000, agora: () => 0 });
  await comServidorLimitado(limitador, async (postTeste) => {
    for (let i = 0; i < 3; i += 1) {
      const falha = await postTeste('/login', { email: 'ninguem@exemplo.com', senha: 'errado-123' });
      assert.equal(falha.status, 401);
      assert.equal(falha.dados.erro, 'E-mail ou senha inválidos.');
    }
    const bloqueado = await postTeste('/login', { email: 'ninguem@exemplo.com', senha: 'errado-123' });
    assert.equal(bloqueado.status, 429);
  });
});

test('sucesso no login zera o contador e a expiração da janela libera o acesso', async () => {
  let agoraMs = 0;
  const limitador = criarLimitadorLogin({ maxTentativas: 3, janelaMs: 60_000, agora: () => agoraMs });
  await comServidorLimitado(limitador, async (postTeste) => {
    await postTeste('/cadastro', { nome: 'Caio', email: 'caio@exemplo.com', senha: 'exemplo-forte-123' });
    const errar = () => postTeste('/login', { email: 'caio@exemplo.com', senha: 'errado-123' });
    const acertar = () => postTeste('/login', { email: 'caio@exemplo.com', senha: 'exemplo-forte-123' });

    assert.equal((await errar()).status, 401);
    assert.equal((await errar()).status, 401);
    assert.equal((await acertar()).status, 200, 'sucesso antes do limite');
    // Contador zerado: mais duas falhas não bloqueiam.
    assert.equal((await errar()).status, 401);
    assert.equal((await errar()).status, 401);
    assert.equal((await acertar()).status, 200);

    // Três falhas seguidas bloqueiam; passado o tempo da janela, libera.
    assert.equal((await errar()).status, 401);
    assert.equal((await errar()).status, 401);
    assert.equal((await errar()).status, 401);
    assert.equal((await acertar()).status, 429);
    agoraMs += 60_001;
    assert.equal((await acertar()).status, 200, 'janela expirada libera o login');
  });
});

// Logout / revogação de token
test('cada token gerado tem um jti único', () => {
  const a = verificarToken(gerarToken({ sub: '123' }, 'chave-de-teste'), 'chave-de-teste');
  const b = verificarToken(gerarToken({ sub: '123' }, 'chave-de-teste'), 'chave-de-teste');
  assert.ok(a.jti, 'token carrega jti');
  assert.notEqual(a.jti, b.jti, 'dois logins do mesmo usuário geram tokens distinguíveis');
});

test('revogador bloqueia o jti revogado e esquece após o token expirar', () => {
  let agoraMs = 0;
  const revogador = criarRevogadorTokens({ agora: () => agoraMs });

  assert.equal(revogador.revogar('token-a', 100), true); // expira em t=100s
  assert.equal(revogador.estaRevogado('token-a'), true);
  assert.equal(revogador.estaRevogado('token-b'), false, 'outro token não é afetado');
  assert.equal(revogador.estaRevogado(undefined), false);
  assert.equal(revogador.tamanho(), 1);

  // Token já expirado não precisa de revogação: nada é guardado.
  assert.equal(revogador.revogar('token-velho', -10), false);
  assert.equal(revogador.tamanho(), 1);

  agoraMs = 101_000; // passou do exp: a entrada é descartada
  assert.equal(revogador.estaRevogado('token-a'), false);
  assert.equal(revogador.tamanho(), 0, 'lista de revogados não cresce sem limite');
});

test('logout revoga o token na hora e um novo login volta a funcionar', async () => {
  await post('/cadastro', { nome: 'Duda', email: 'duda@exemplo.com', senha: 'exemplo-forte-123' });
  const login = await post('/login', { email: 'duda@exemplo.com', senha: 'exemplo-forte-123' });
  assert.equal(login.status, 200);
  const cabecalho = { Authorization: `Bearer ${login.dados.token}` };

  const antes = await fetch(`${base}/perfil`, { headers: cabecalho });
  assert.equal(antes.status, 200, 'token válido antes do logout');

  const logout = await fetch(`${base}/logout`, { method: 'POST', headers: cabecalho });
  assert.equal(logout.status, 200);

  const depois = await fetch(`${base}/perfil`, { headers: cabecalho });
  assert.equal(depois.status, 401, 'mesmo token, ainda sem expirar, é recusado após o logout');

  const logoutDeNovo = await fetch(`${base}/logout`, { method: 'POST', headers: cabecalho });
  assert.equal(logoutDeNovo.status, 401, 'token revogado não faz logout de novo');

  const novoLogin = await post('/login', { email: 'duda@exemplo.com', senha: 'exemplo-forte-123' });
  assert.equal(novoLogin.status, 200);
  assert.notEqual(novoLogin.dados.token, login.dados.token);
  const perfilNovo = await fetch(`${base}/perfil`, {
    headers: { Authorization: `Bearer ${novoLogin.dados.token}` },
  });
  assert.equal(perfilNovo.status, 200, 'token do novo login funciona normalmente');
});

test('logout sem token ou com token inválido retorna 401', async () => {
  const semToken = await fetch(`${base}/logout`, { method: 'POST' });
  assert.equal(semToken.status, 401);

  const invalido = await fetch(`${base}/logout`, {
    method: 'POST',
    headers: { Authorization: 'Bearer nao-e-um-token' },
  });
  assert.equal(invalido.status, 401);
});

// Troca de senha autenticada
async function postComToken(rota, corpo, token) {
  const res = await fetch(base + rota, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(corpo),
  });
  return { status: res.status, dados: await res.json() };
}

async function cadastrarELogar(email) {
  await post('/cadastro', { nome: 'Teste', email, senha: 'exemplo-forte-123' });
  const login = await post('/login', { email, senha: 'exemplo-forte-123' });
  assert.equal(login.status, 200);
  return login.dados.token;
}

test('alterar senha sem token ou com token inválido retorna 401', async () => {
  const corpo = { senhaAtual: 'exemplo-forte-123', novaSenha: 'nova-senha-forte-456' };
  assert.equal((await postComToken('/alterar-senha', corpo, null)).status, 401);
  assert.equal((await postComToken('/alterar-senha', corpo, 'nao-e-um-token')).status, 401);
});

test('alterar senha com a senha atual errada retorna 401 e não troca nada', async () => {
  const token = await cadastrarELogar('elisa@exemplo.com');
  const resultado = await postComToken(
    '/alterar-senha',
    { senhaAtual: 'errado-123', novaSenha: 'nova-senha-forte-456' },
    token,
  );
  assert.equal(resultado.status, 401);
  assert.equal(resultado.dados.erro, 'Senha atual inválida.');

  // A senha continua a antiga e o token continua válido.
  assert.equal((await post('/login', { email: 'elisa@exemplo.com', senha: 'exemplo-forte-123' })).status, 200);
  const perfil = await fetch(`${base}/perfil`, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(perfil.status, 200);
});

test('alterar senha recusa nova senha curta ou igual à atual', async () => {
  const token = await cadastrarELogar('fabio@exemplo.com');
  const curta = await postComToken(
    '/alterar-senha',
    { senhaAtual: 'exemplo-forte-123', novaSenha: 'curta' },
    token,
  );
  assert.equal(curta.status, 400);
  assert.match(curta.dados.erro, /pelo menos 8 caracteres/);

  const igual = await postComToken(
    '/alterar-senha',
    { senhaAtual: 'exemplo-forte-123', novaSenha: 'exemplo-forte-123' },
    token,
  );
  assert.equal(igual.status, 400);
  assert.match(igual.dados.erro, /diferente da atual/);
});

test('troca de senha revoga os tokens anteriores e só a senha nova loga', async () => {
  const tokenAtual = await cadastrarELogar('gabi@exemplo.com');
  // Segundo login simula outro dispositivo logado com a mesma conta.
  const outroLogin = await post('/login', { email: 'gabi@exemplo.com', senha: 'exemplo-forte-123' });
  const tokenOutroDispositivo = outroLogin.dados.token;

  const troca = await postComToken(
    '/alterar-senha',
    { senhaAtual: 'exemplo-forte-123', novaSenha: 'nova-senha-forte-456' },
    tokenAtual,
  );
  assert.equal(troca.status, 200);
  assert.ok(troca.dados.token, 'resposta traz token novo para a sessão atual');
  assert.ok(!JSON.stringify(troca.dados).includes('nova-senha-forte-456'), 'senha nova não vaza na resposta');

  for (const tokenVelho of [tokenAtual, tokenOutroDispositivo]) {
    const perfil = await fetch(`${base}/perfil`, {
      headers: { Authorization: `Bearer ${tokenVelho}` },
    });
    assert.equal(perfil.status, 401, 'token emitido antes da troca é revogado');
  }

  const perfilNovo = await fetch(`${base}/perfil`, {
    headers: { Authorization: `Bearer ${troca.dados.token}` },
  });
  assert.equal(perfilNovo.status, 200, 'token novo da sessão atual funciona');

  assert.equal(
    (await post('/login', { email: 'gabi@exemplo.com', senha: 'exemplo-forte-123' })).status,
    401,
    'senha antiga não loga mais',
  );
  assert.equal(
    (await post('/login', { email: 'gabi@exemplo.com', senha: 'nova-senha-forte-456' })).status,
    200,
    'senha nova loga',
  );
});

// Refresh token com rotação e detecção de reuso
test('gerenciador de refresh rotaciona, detecta reuso e expira', () => {
  let agoraMs = 0;
  const gerenciador = criarGerenciadorRefresh({ validadeMs: 60_000, agora: () => agoraMs });

  const primeiro = gerenciador.emitir('usuario-1');
  assert.equal(primeiro.expiraEmSegundos, 60);
  assert.ok(primeiro.token.length >= 40, 'refresh é um valor opaco longo e aleatório');

  const rotacao = gerenciador.rotacionar(primeiro.token);
  assert.equal(rotacao.usuarioId, 'usuario-1');
  assert.notEqual(rotacao.token, primeiro.token, 'rotação entrega um refresh novo');

  // Reapresentar o refresh já usado é sinal de roubo: a família
  // inteira cai, inclusive o substituto legítimo.
  assert.equal(gerenciador.rotacionar(primeiro.token), null, 'reuso é recusado');
  assert.equal(gerenciador.rotacionar(rotacao.token), null, 'família revogada após o reuso');

  // Refresh desconhecido ou expirado também é recusado.
  assert.equal(gerenciador.rotacionar('nao-existe'), null);
  const segundo = gerenciador.emitir('usuario-1');
  agoraMs += 60_001;
  assert.equal(gerenciador.rotacionar(segundo.token), null, 'refresh expirado não renova');
});

test('login entrega refresh e POST /refresh renova a sessão sem senha', async () => {
  await post('/cadastro', { nome: 'Heitor', email: 'heitor@exemplo.com', senha: 'exemplo-forte-123' });
  const login = await post('/login', { email: 'heitor@exemplo.com', senha: 'exemplo-forte-123' });
  assert.equal(login.status, 200);
  assert.ok(login.dados.refreshToken, 'login entrega refresh token');
  assert.equal(login.dados.refreshExpiraEmSegundos, 7 * 24 * 60 * 60);

  const renovacao = await post('/refresh', { refreshToken: login.dados.refreshToken });
  assert.equal(renovacao.status, 200);
  assert.ok(renovacao.dados.token, 'renovação entrega token de acesso novo');
  assert.notEqual(renovacao.dados.refreshToken, login.dados.refreshToken, 'refresh rotaciona');

  const perfil = await fetch(`${base}/perfil`, {
    headers: { Authorization: `Bearer ${renovacao.dados.token}` },
  });
  assert.equal(perfil.status, 200, 'token de acesso renovado funciona');

  assert.equal((await post('/refresh', { refreshToken: 'inventado' })).status, 401);
  assert.equal((await post('/refresh', {})).status, 401, 'sem refreshToken também é 401');
});

test('reutilizar refresh já rotacionado revoga a família inteira', async () => {
  await post('/cadastro', { nome: 'Iris', email: 'iris@exemplo.com', senha: 'exemplo-forte-123' });
  const login = await post('/login', { email: 'iris@exemplo.com', senha: 'exemplo-forte-123' });

  const renovacao = await post('/refresh', { refreshToken: login.dados.refreshToken });
  assert.equal(renovacao.status, 200);

  // O refresh antigo aparece de novo (ex.: cópia roubada): 401 e o
  // substituto legítimo também deixa de valer.
  assert.equal((await post('/refresh', { refreshToken: login.dados.refreshToken })).status, 401);
  assert.equal(
    (await post('/refresh', { refreshToken: renovacao.dados.refreshToken })).status,
    401,
    'família revogada: é preciso logar de novo',
  );

  const novoLogin = await post('/login', { email: 'iris@exemplo.com', senha: 'exemplo-forte-123' });
  assert.equal(novoLogin.status, 200);
  assert.equal((await post('/refresh', { refreshToken: novoLogin.dados.refreshToken })).status, 200);
});

test('logout com refreshToken revoga a sessão inteira', async () => {
  await post('/cadastro', { nome: 'Joao', email: 'joao@exemplo.com', senha: 'exemplo-forte-123' });
  const login = await post('/login', { email: 'joao@exemplo.com', senha: 'exemplo-forte-123' });

  const logout = await postComToken('/logout', { refreshToken: login.dados.refreshToken }, login.dados.token);
  assert.equal(logout.status, 200);

  assert.equal(
    (await post('/refresh', { refreshToken: login.dados.refreshToken })).status,
    401,
    'refresh não renasce depois do logout',
  );
});

test('troca de senha revoga os refresh anteriores e entrega um novo', async () => {
  await post('/cadastro', { nome: 'Karla', email: 'karla@exemplo.com', senha: 'exemplo-forte-123' });
  const login = await post('/login', { email: 'karla@exemplo.com', senha: 'exemplo-forte-123' });
  const outroLogin = await post('/login', { email: 'karla@exemplo.com', senha: 'exemplo-forte-123' });

  const troca = await postComToken(
    '/alterar-senha',
    { senhaAtual: 'exemplo-forte-123', novaSenha: 'nova-senha-forte-456' },
    login.dados.token,
  );
  assert.equal(troca.status, 200);
  assert.ok(troca.dados.refreshToken, 'resposta traz refresh novo para a sessão atual');

  for (const refreshVelho of [login.dados.refreshToken, outroLogin.dados.refreshToken]) {
    assert.equal(
      (await post('/refresh', { refreshToken: refreshVelho })).status,
      401,
      'refresh de antes da troca é revogado',
    );
  }
  assert.equal(
    (await post('/refresh', { refreshToken: troca.dados.refreshToken })).status,
    200,
    'refresh novo da sessão atual funciona',
  );
});
