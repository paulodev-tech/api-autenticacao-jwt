'use strict';

const crypto = require('node:crypto');

/**
 * Autenticação sem dependências externas:
 * - Senha guardada com scrypt + salt aleatório (nunca em texto puro).
 * - Token no formato JWT (HS256), assinado com HMAC-SHA256 e com expiração.
 * - Cada token carrega um `jti` único, que permite revogá-lo no logout
 *   antes de ele expirar (ver criarRevogadorTokens).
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
    // jti: identificador único do token, usado para revogá-lo no logout.
    JSON.stringify({ jti: crypto.randomUUID(), ...payload, iat: agora, exp: agora + expiraEmSegundos }),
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

/**
 * Limitador de tentativas de login (proteção contra força bruta).
 *
 * Guarda os instantes das tentativas falhas recentes de cada chave
 * (ex.: "email:alguem@exemplo.com" e "ip:203.0.113.10"). Se uma chave
 * acumular `maxTentativas` falhas dentro da janela deslizante de
 * `janelaMs`, novas tentativas são bloqueadas até a falha mais antiga
 * sair da janela. Tentativas bloqueadas NÃO são registradas, para o
 * bloqueio não se estender indefinidamente. Um login com sucesso zera
 * o contador das chaves envolvidas.
 *
 * `agora` é injetável para os testes controlarem o relógio sem esperar
 * o tempo real passar. O estado fica em memória: reiniciar o servidor
 * zera os contadores e, com várias instâncias, seria preciso um
 * armazenamento compartilhado (ex.: Redis ou banco de dados).
 */
function criarLimitadorLogin({ maxTentativas = 5, janelaMs = 15 * 60 * 1000, agora = () => Date.now() } = {}) {
  const limite = Math.max(1, Math.floor(maxTentativas) || 1);
  const janela = Math.max(1, Math.floor(janelaMs) || 1);
  const falhas = new Map(); // chave -> instantes (ms) das falhas recentes

  // Remove as falhas que já saíram da janela e devolve as que restam.
  function recentes(chave, instante) {
    const dentroDaJanela = (falhas.get(chave) || []).filter((t) => t > instante - janela);
    if (dentroDaJanela.length === 0) falhas.delete(chave);
    else falhas.set(chave, dentroDaJanela);
    return dentroDaJanela;
  }

  function chavesValidas(chaves) {
    return [...new Set((chaves || []).filter(Boolean))];
  }

  return {
    /**
     * Diz se alguma das chaves já atingiu o limite. Quando bloqueado,
     * `retryAfterSegundos` é o tempo até a falha mais antiga sair da
     * janela (o maior entre as chaves bloqueadas).
     */
    verificar(chaves) {
      const instante = agora();
      let retryAfterSegundos = 0;
      for (const chave of chavesValidas(chaves)) {
        const tentativas = recentes(chave, instante);
        if (tentativas.length >= limite) {
          const esperaMs = tentativas[0] + janela - instante;
          retryAfterSegundos = Math.max(retryAfterSegundos, Math.ceil(esperaMs / 1000));
        }
      }
      return { bloqueado: retryAfterSegundos > 0, retryAfterSegundos };
    },

    registrarFalha(chaves) {
      const instante = agora();
      for (const chave of chavesValidas(chaves)) {
        const tentativas = recentes(chave, instante);
        tentativas.push(instante);
        falhas.set(chave, tentativas);
      }
    },

    /** Login com sucesso zera o contador das chaves envolvidas. */
    registrarSucesso(chaves) {
      for (const chave of chavesValidas(chaves)) falhas.delete(chave);
    },
  };
}

/**
 * Revogador de tokens (logout de verdade).
 *
 * JWT é stateless: sem isto, um token continua válido até expirar,
 * mesmo depois do logout. O revogador guarda o `jti` dos tokens
 * revogados até o `exp` deles; depois disso o próprio token já seria
 * recusado por expiração, então a entrada é descartada e a lista não
 * cresce sem limite. Revogar um token já expirado não guarda nada.
 *
 * `agora` é injetável para os testes controlarem o relógio. O estado
 * fica em memória: reiniciar o servidor esquece as revogações e, com
 * várias instâncias, seria preciso um armazenamento compartilhado
 * (ex.: Redis ou banco de dados).
 */
function criarRevogadorTokens({ agora = () => Date.now() } = {}) {
  const revogados = new Map(); // jti -> exp (segundos desde a época)

  // verificarToken aceita o token enquanto exp >= agora; só descarta
  // a revogação quando o token já seria recusado por expiração.
  function limparExpirados() {
    const agoraSegundos = Math.floor(agora() / 1000);
    for (const [jti, exp] of revogados) {
      if (exp < agoraSegundos) revogados.delete(jti);
    }
  }

  return {
    /** Revoga o token de `jti` até ele expirar. Retorna se guardou. */
    revogar(jti, exp) {
      if (!jti || !exp) return false;
      limparExpirados();
      if (exp < Math.floor(agora() / 1000)) return false; // já expirado: nada a revogar
      revogados.set(jti, exp);
      return true;
    },

    estaRevogado(jti) {
      if (!jti) return false;
      limparExpirados();
      return revogados.has(jti);
    },

    /** Quantas revogações ainda estão valendo (útil em testes/monitoramento). */
    tamanho() {
      limparExpirados();
      return revogados.size;
    },
  };
}

module.exports = {
  hashSenha,
  verificarSenha,
  gerarToken,
  verificarToken,
  criarLimitadorLogin,
  criarRevogadorTokens,
};
