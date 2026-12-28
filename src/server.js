'use strict';

const { criarServidor } = require('./app');

const porta = process.env.PORT || 3000;
criarServidor().listen(porta, () => {
  console.log(`API de autenticação rodando em http://localhost:${porta}`);
});
