'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { hashSenha, verificarSenha, gerarToken, verificarToken, criarLimitadorLogin } = require('../src/auth');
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
