'use strict';

const crypto = require('node:crypto');

/**
 * Autenticação sem dependências externas:
 * - Senha guardada com scrypt + salt aleatório (nunca em texto puro).
 * - Token no formato JWT (HS256), assinado com HMAC-SHA256 e com expiração.
 */

function hashSenha(senha) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(senha, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verificarSenha(senha, armazenado) {
  const [salt, hashEsperado] = String(armazenado).split(':');
  if (!salt || !hashEsperado) return false;
  const hash = crypto.scryptSync(senha, salt, 64);
  const esperado = Buffer.from(hashEsperado, 'hex');
  // Comparação em tempo constante para não vazar informação pelo tempo de resposta.
  return hash.length === esperado.length && crypto.timingSafeEqual(hash, esperado);
}

function base64url(texto) {
  return Buffer.from(texto).toString('base64url');
}

function assinar(dados, segredo) {
  return crypto.createHmac('sha256', segredo).update(dados).digest('base64url');
}

function gerarToken(payload, segredo, expiraEmSegundos = 3600) {
  const cabecalho = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const agora = Math.floor(Date.now() / 1000);
  const corpo = base64url(
    JSON.stringify({ ...payload, iat: agora, exp: agora + expiraEmSegundos }),
  );
  const assinatura = assinar(`${cabecalho}.${corpo}`, segredo);
  return `${cabecalho}.${corpo}.${assinatura}`;
}

/** Retorna o payload se o token for válido e não tiver expirado; senão, null. */
function verificarToken(token, segredo) {
  if (typeof token !== 'string') return null;
  const partes = token.split('.');
  if (partes.length !== 3) return null;
  const [cabecalho, corpo, assinatura] = partes;

  const esperada = assinar(`${cabecalho}.${corpo}`, segredo);
  const a = Buffer.from(assinatura);
  const b = Buffer.from(esperada);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  let payload;
  try {
    payload = JSON.parse(Buffer.from(corpo, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

module.exports = { hashSenha, verificarSenha, gerarToken, verificarToken };
