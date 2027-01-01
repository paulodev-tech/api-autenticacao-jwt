'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const {
  hashSenha,
  verificarSenha,
  gerarToken,
  verificarToken,
  criarLimitadorLogin,
  criarRevogadorTokens,
  criarGerenciadorRefresh,
} = require('./auth');

const SEGREDO = process.env.JWT_SECRET || 'segredo-de-desenvolvimento-troque-em-producao';

// Usuários em memória: suficiente para demonstrar o fluxo.
// Em produção, troque por um banco de dados.
const usuarios = new Map(); // email -> { id, nome, email, senhaHash, versaoToken }

function responder(res, status, dados, cabecalhosExtras = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...cabecalhosExtras });
  res.end(JSON.stringify(dados));
}

// Lê um inteiro positivo de variável de ambiente; valor ausente ou
// inválido cai no padrão, para uma configuração errada não desligar
// a proteção contra força bruta.
function inteiroPositivo(valor, padrao) {
  const numero = Number.parseInt(valor, 10);
  return Number.isInteger(numero) && numero > 0 ? numero : padrao;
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
    // Versão que vai dentro de cada token emitido. Trocar a senha
    // incrementa a versão e, com isso, revoga todos os tokens
    // emitidos antes da troca (ver alterarSenha/autenticar).
    versaoToken: 1,
  };
  usuarios.set(chave, usuario);
  return responder(res, 201, { id: usuario.id, nome: usuario.nome, email: usuario.email });
}

/**
 * Monta a resposta de sessão: token de acesso (JWT, 1 hora) + refresh
 * token opaco (7 dias), que renova a sessão em POST /refresh sem
 * pedir a senha de novo.
 */
function emitirSessao(usuario, gerenciadorRefresh) {
  const token = gerarToken(
    { sub: usuario.id, nome: usuario.nome, versao: usuario.versaoToken },
    SEGREDO,
  );
  const refresh = gerenciadorRefresh.emitir(usuario.id);
  return {
    token,
    expiraEmSegundos: 3600,
    refreshToken: refresh.token,
    refreshExpiraEmSegundos: refresh.expiraEmSegundos,
  };
}

async function entrar(req, res, limitador, gerenciadorRefresh) {
  const { email, senha } = await lerCorpo(req);
  const emailNormalizado = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const chaveEmail = emailNormalizado ? `email:${emailNormalizado}` : null;
  const chaveIp = `ip:${req.socket.remoteAddress || 'desconhecido'}`;
  const chaves = [chaveEmail, chaveIp];

  // Proteção contra força bruta: conta falhas por e-mail e por IP.
  // E-mails inexistentes também contam e também são bloqueados, para
  // a resposta não revelar quais e-mails estão cadastrados.
  const { bloqueado, retryAfterSegundos } = limitador.verificar(chaves);
  if (bloqueado) {
    const espera = retryAfterSegundos >= 60
      ? `${Math.ceil(retryAfterSegundos / 60)} minuto(s)`
      : `${retryAfterSegundos} segundo(s)`;
    return responder(
      res,
      429,
      {
        erro: `Muitas tentativas de login. Tente novamente em ${espera}.`,
        tenteNovamenteEmSegundos: retryAfterSegundos,
      },
      { 'Retry-After': String(retryAfterSegundos) },
    );
  }

  const usuario = emailNormalizado ? usuarios.get(emailNormalizado) : undefined;
  // Mesma resposta para e-mail inexistente e senha errada:
  // não revela quais e-mails estão cadastrados.
  if (!usuario || !senha || !verificarSenha(String(senha), usuario.senhaHash)) {
    limitador.registrarFalha(chaves);
    return responder(res, 401, { erro: 'E-mail ou senha inválidos.' });
  }
  limitador.registrarSucesso(chaves);
  return responder(res, 200, emitirSessao(usuario, gerenciadorRefresh));
}

/**
 * Renovação de sessão: troca o refresh token por um par novo
 * (acesso + refresh), sem pedir a senha. O refresh apresentado é
 * queimado na troca (rotação); apresentá-lo de novo é tratado como
 * roubo e revoga a família inteira (ver criarGerenciadorRefresh).
 * Refresh desconhecido, expirado ou reutilizado retorna o mesmo 401.
 */
async function renovar(req, res, gerenciadorRefresh) {
  const { refreshToken } = await lerCorpo(req);
  const rotacao = gerenciadorRefresh.rotacionar(refreshToken);
  const usuario = rotacao
    ? [...usuarios.values()].find((u) => u.id === rotacao.usuarioId)
    : undefined;
  if (!rotacao || !usuario) {
    return responder(res, 401, { erro: 'Refresh token inválido, expirado ou já utilizado.' });
  }
  const token = gerarToken(
    { sub: usuario.id, nome: usuario.nome, versao: usuario.versaoToken },
    SEGREDO,
  );
  return responder(res, 200, {
    token,
    expiraEmSegundos: 3600,
    refreshToken: rotacao.token,
    refreshExpiraEmSegundos: rotacao.expiraEmSegundos,
  });
}

/**
 * Autentica pelo header Authorization. Retorna { usuario, payload }
 * ou null se o token estiver ausente, inválido, expirado, revogado
 * (logout), emitido antes da última troca de senha (versão antiga)
 * ou apontar para um usuário que não existe mais.
 */
function autenticar(req, revogador) {
  const cabecalho = req.headers.authorization || '';
  const token = cabecalho.startsWith('Bearer ') ? cabecalho.slice(7) : null;
  const payload = token ? verificarToken(token, SEGREDO) : null;
  if (!payload || revogador.estaRevogado(payload.jti)) return null;
  const usuario = [...usuarios.values()].find((u) => u.id === payload.sub);
  if (!usuario || payload.versao !== usuario.versaoToken) return null;
  return { usuario, payload };
}

function perfil(req, res, revogador) {
  const autenticacao = autenticar(req, revogador);
  if (!autenticacao) {
    return responder(res, 401, { erro: 'Token ausente, inválido, expirado ou revogado.' });
  }
  const { usuario } = autenticacao;
  return responder(res, 200, { id: usuario.id, nome: usuario.nome, email: usuario.email });
}

/**
 * Logout: revoga o token apresentado, que deixa de ser aceito na hora,
 * mesmo sem ter expirado. Se o corpo trouxer o refreshToken da sessão,
 * a família dele também é revogada, para a sessão não renascer em
 * POST /refresh. Um novo login gera outro token (outro jti), que
 * funciona normalmente.
 */
async function sair(req, res, revogador, gerenciadorRefresh) {
  const autenticacao = autenticar(req, revogador);
  if (!autenticacao) {
    return responder(res, 401, { erro: 'Token ausente, inválido, expirado ou revogado.' });
  }
  const { payload } = autenticacao;
  if (!payload.jti) {
    return responder(res, 400, { erro: 'Token sem identificador (jti) não pode ser revogado.' });
  }
  const { refreshToken } = await lerCorpo(req).catch(() => ({}));
  revogador.revogar(payload.jti, payload.exp);
  if (refreshToken) gerenciadorRefresh.revogar(refreshToken);
  return responder(res, 200, { mensagem: 'Logout realizado. O token foi revogado.' });
}

/**
 * Troca de senha autenticada: exige token válido E a senha atual
 * correta (um token roubado, sozinho, não troca a senha). A nova
 * senha segue a mesma regra do cadastro (mínimo 8 caracteres) e
 * precisa ser diferente da atual.
 *
 * Ao trocar, a versão do usuário incrementa: todos os tokens
 * emitidos antes da troca — inclusive o usado nesta requisição e
 * os de outros dispositivos — deixam de ser aceitos na hora, sem
 * precisar guardar cada `jti`. A resposta traz um token novo (já na
 * versão nova) para a sessão atual continuar logada; nos outros
 * dispositivos é preciso logar de novo, já com a senha nova.
 */
async function alterarSenha(req, res, revogador, gerenciadorRefresh) {
  const autenticacao = autenticar(req, revogador);
  if (!autenticacao) {
    return responder(res, 401, { erro: 'Token ausente, inválido, expirado ou revogado.' });
  }
  const { usuario } = autenticacao;
  const { senhaAtual, novaSenha } = await lerCorpo(req);

  if (!senhaAtual || typeof senhaAtual !== 'string' || !verificarSenha(senhaAtual, usuario.senhaHash)) {
    return responder(res, 401, { erro: 'Senha atual inválida.' });
  }
  if (!novaSenha || typeof novaSenha !== 'string' || novaSenha.length < 8) {
    return responder(res, 400, { erro: 'A nova senha precisa ter pelo menos 8 caracteres.' });
  }
  if (novaSenha === senhaAtual) {
    return responder(res, 400, { erro: 'A nova senha precisa ser diferente da atual.' });
  }

  usuario.senhaHash = hashSenha(novaSenha);
  usuario.versaoToken += 1; // revoga todos os tokens emitidos antes da troca
  gerenciadorRefresh.revogarDoUsuario(usuario.id); // e todos os refresh, de qualquer dispositivo
  return responder(res, 200, {
    mensagem: 'Senha alterada. Tokens anteriores foram revogados; use o token novo nesta sessão.',
    ...emitirSessao(usuario, gerenciadorRefresh),
  });
}

/**
 * `opcoes.limitadorLogin` permite injetar um limitador nos testes
 * (ex.: com relógio falso). Sem ele, o limite vem das variáveis de
 * ambiente LOGIN_MAX_TENTATIVAS (padrão 5) e LOGIN_JANELA_MINUTOS
 * (padrão 15). `opcoes.revogadorTokens` injeta o revogador do logout
 * e `opcoes.gerenciadorRefresh` o gerenciador de refresh tokens.
 */
function criarServidor(opcoes = {}) {
  const limitador = opcoes.limitadorLogin || criarLimitadorLogin({
    maxTentativas: inteiroPositivo(process.env.LOGIN_MAX_TENTATIVAS, 5),
    janelaMs: inteiroPositivo(process.env.LOGIN_JANELA_MINUTOS, 15) * 60 * 1000,
  });
  const revogador = opcoes.revogadorTokens || criarRevogadorTokens();
  const gerenciadorRefresh = opcoes.gerenciadorRefresh || criarGerenciadorRefresh();
  return http.createServer(async (req, res) => {
    try {
      const rota = `${req.method} ${req.url.split('?')[0]}`;
      if (rota === 'POST /cadastro') return await cadastrar(req, res);
      if (rota === 'POST /login') return await entrar(req, res, limitador, gerenciadorRefresh);
      if (rota === 'POST /refresh') return await renovar(req, res, gerenciadorRefresh);
      if (rota === 'POST /logout') return await sair(req, res, revogador, gerenciadorRefresh);
      if (rota === 'POST /alterar-senha') return await alterarSenha(req, res, revogador, gerenciadorRefresh);
      if (rota === 'GET /perfil') return perfil(req, res, revogador);
      if (rota === 'GET /') {
        return responder(res, 200, {
          servico: 'api-autenticacao-jwt',
          rotas: [
            'POST /cadastro',
            'POST /login',
            'POST /refresh',
            'POST /logout (Bearer token)',
            'POST /alterar-senha (Bearer token)',
            'GET /perfil (Bearer token)',
          ],
        });
      }
      return responder(res, 404, { erro: 'Rota não encontrada.' });
    } catch (erro) {
      return responder(res, 400, { erro: erro.message || 'Requisição inválida.' });
    }
  });
}

module.exports = { criarServidor };
