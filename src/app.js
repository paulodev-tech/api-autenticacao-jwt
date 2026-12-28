'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const { hashSenha, verificarSenha, gerarToken, verificarToken } = require('./auth');

const SEGREDO = process.env.JWT_SECRET || 'segredo-de-desenvolvimento-troque-em-producao';

// Usuários em memória: suficiente para demonstrar o fluxo.
// Em produção, troque por um banco de dados.
const usuarios = new Map(); // email -> { id, nome, email, senhaHash }

function responder(res, status, dados) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(dados));
}

function lerCorpo(req) {
  return new Promise((resolve, reject) => {
    let dados = '';
    req.on('data', (parte) => {
      dados += parte;
      if (dados.length > 100_000) reject(new Error('corpo muito grande'));
    });
    req.on('end', () => {
      if (!dados) return resolve({});
      try {
        resolve(JSON.parse(dados));
      } catch {
        reject(new Error('JSON inválido'));
      }
    });
    req.on('error', reject);
  });
}

const EMAIL_VALIDO = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function cadastrar(req, res) {
  const { nome, email, senha } = await lerCorpo(req);
  if (!nome || typeof nome !== 'string' || nome.trim().length < 2) {
    return responder(res, 400, { erro: 'Informe um nome com pelo menos 2 caracteres.' });
  }
  if (!email || !EMAIL_VALIDO.test(email)) {
    return responder(res, 400, { erro: 'Informe um e-mail válido.' });
  }
  if (!senha || typeof senha !== 'string' || senha.length < 8) {
    return responder(res, 400, { erro: 'A senha precisa ter pelo menos 8 caracteres.' });
  }
  const chave = email.toLowerCase();
  if (usuarios.has(chave)) {
    return responder(res, 409, { erro: 'Já existe uma conta com esse e-mail.' });
  }
  const usuario = {
    id: crypto.randomUUID(),
    nome: nome.trim(),
    email: chave,
    senhaHash: hashSenha(senha),
  };
  usuarios.set(chave, usuario);
  return responder(res, 201, { id: usuario.id, nome: usuario.nome, email: usuario.email });
}

async function entrar(req, res) {
  const { email, senha } = await lerCorpo(req);
  const usuario = email ? usuarios.get(String(email).toLowerCase()) : undefined;
  // Mesma resposta para e-mail inexistente e senha errada:
  // não revela quais e-mails estão cadastrados.
  if (!usuario || !senha || !verificarSenha(String(senha), usuario.senhaHash)) {
    return responder(res, 401, { erro: 'E-mail ou senha inválidos.' });
  }
  const token = gerarToken({ sub: usuario.id, nome: usuario.nome }, SEGREDO);
  return responder(res, 200, { token, expiraEmSegundos: 3600 });
}

function perfil(req, res) {
  const cabecalho = req.headers.authorization || '';
  const token = cabecalho.startsWith('Bearer ') ? cabecalho.slice(7) : null;
  const payload = token ? verificarToken(token, SEGREDO) : null;
  if (!payload) {
    return responder(res, 401, { erro: 'Token ausente, inválido ou expirado.' });
  }
  const usuario = [...usuarios.values()].find((u) => u.id === payload.sub);
  if (!usuario) return responder(res, 401, { erro: 'Usuário do token não existe mais.' });
  return responder(res, 200, { id: usuario.id, nome: usuario.nome, email: usuario.email });
}

function criarServidor() {
  return http.createServer(async (req, res) => {
    try {
      const rota = `${req.method} ${req.url.split('?')[0]}`;
      if (rota === 'POST /cadastro') return await cadastrar(req, res);
      if (rota === 'POST /login') return await entrar(req, res);
      if (rota === 'GET /perfil') return perfil(req, res);
      if (rota === 'GET /') {
        return responder(res, 200, {
          servico: 'api-autenticacao-jwt',
          rotas: ['POST /cadastro', 'POST /login', 'GET /perfil (Bearer token)'],
        });
      }
      return responder(res, 404, { erro: 'Rota não encontrada.' });
    } catch (erro) {
      return responder(res, 400, { erro: erro.message || 'Requisição inválida.' });
    }
  });
}

module.exports = { criarServidor };
