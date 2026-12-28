'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { hashSenha, verificarSenha, gerarToken, verificarToken } = require('../src/auth');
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
