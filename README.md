# Sorteio de Natal — duas keys de 30 dias

Aplicação React/Express com inscrições pendentes, confirmação de retorno, painel administrativo e sorteio de duas pessoas distintas. A página em português reutiliza a música e os quatro quadros animados do Papai Noel fornecidos.

## Configuração protegida

No ambiente de execução do servidor, configure os segredos `ADMIN_PASSWORD` e `FIREBASE_SERVICE_ACCOUNT_JSON`. O segundo deve conter o JSON da conta de serviço do Firebase com acesso ao projeto e ao Realtime Database; nunca copie seu conteúdo para código do navegador, Git, ZIP ou mensagem. A senha administrativa também não deve ser colocada em arquivos. A senha escolhida é curta e previsível; para uso público, troque-a por uma senha aleatória longa no gerenciador de segredos.

O endereço do banco está fixado no servidor como `https://natal-623a7-default-rtdb.firebaseio.com`. O servidor obtém um token OAuth de curta duração e acessa o Realtime Database por REST. Nome e contato são criptografados em AES-256-GCM antes da gravação; o token de confirmação é armazenado apenas como hash. As rotas administrativas exigem sessão e não devolvem dados à página pública. Aplique `firebase.rules.json` nas regras do Realtime Database para negar acesso direto de visitantes. As rotas do servidor continuam usando a conta de serviço privilegiada. Não inclua credenciais reais em `.env.example`.

## Execução

No projeto fonte, use `pnpm dev` para desenvolvimento, `pnpm check` para TypeScript, `pnpm test` para os testes disponíveis e `pnpm build` para produção. O Express escuta a porta 3000 (ou `PORT`). O ZIP solicitado contém uma distribuição plana; com Node.js e pnpm, instale as dependências e execute `pnpm start` em um ambiente que injete os dois segredos protegidos. Não use `.env.example` como local para credenciais reais.

## Configurar o Alpha

1. Acesse `/admin`, entre com a senha configurada e cole o link HTTPS curto criado no Alpha.
2. Copie a URL de retorno exibida pelo painel e cadastre-a como destino final no Alpha.
3. Use o mesmo navegador para iniciar o cadastro, passar pelo Alpha e retornar à aplicação. A rota `/retorno` confirma a inscrição com um token de uso único.

**Limite importante:** sem API, webhook ou assinatura documentada do Alpha, o site só consegue comprovar que a pessoa retornou com o token pendente. Isso não comprova que ela concluiu ou validou etapas internas do encurtador. Não anunciar a passagem como verificada pelo provedor.

## Privacidade e sorteio

O painel usa cookie `HttpOnly; Secure; SameSite=None`, validação de origem, assinatura HMAC e limite de tentativas. A listagem de contatos exige sessão autenticada e usa `no-store`. O formulário pede consentimento e limita a finalidade dos dados à operação do sorteio. O sorteio seleciona dois IDs diferentes com aleatoriedade criptográfica, exige pelo menos dois cadastros confirmados e grava um único resultado no Firebase.

O site ainda não foi publicado. Para uso externo, confirme a credencial do Firebase, aplique as regras, configure o link e retorno no Alpha, use uma senha forte e publique o projeto com HTTPS. `firebase.rules.json` é uma política para aplicação manual no Firebase Console ou Firebase CLI; ela não foi enviada automaticamente ao banco.


## Publicação no Vercel

Este ZIP usa o preset Express (`vercel.json`) e o arquivo de entrada `server.js`. Para manter a pasta plana, os arquivos de site ficam no mesmo diretório; o servidor os entrega por rotas explícitas e a função Vercel inclui os arquivos do diretório raiz. O lockfile desta distribuição foi regenerado para não depender de ajustes de workspace ausentes. Configure `ADMIN_PASSWORD` e `FIREBASE_SERVICE_ACCOUNT_JSON` no painel Environment Variables do Vercel como segredos, aplique o JSON de regras no Firebase e publique uma nova implantação.
