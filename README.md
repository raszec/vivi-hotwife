# Vivi Hotwife — servidor Pix (DominiPay)

Checkout mobile com pagamento Pix caindo na conta DominiPay.
Planos: Mensal R$ 24,90 · Trimestral R$ 42,33 (-15%) · VIP R$ 59,76 (-20%).

## Como funciona
1. Cliente escolhe o plano, informa e-mail e confirma 18+.
2. O servidor cria a cobrança na API da DominiPay (`POST /api-public/payments`).
3. A página mostra QR Code + Pix copia e cola.
4. A página consulta o status a cada 4s (`GET /api-public/payments/{id}`) e libera o acesso ao confirmar.
5. Webhook opcional em `/api/webhook` recebe as mudanças de status.

O token da DominiPay fica **só no servidor** (variável de ambiente), nunca no navegador.

## Variáveis de ambiente
- `DOMINIPAY_TOKEN` — token da loja gerado no painel da DominiPay (obrigatória)
- `PORT` — porta (padrão 3000; hospedagens costumam definir sozinhas)
- `PUBLIC_URL` — URL pública do site, ex. `https://vivihotwife.com.br` (para o webhook)
- `ACCESS_LINK` — link liberado após o pagamento (ex.: canal VIP do Telegram)

## Rodar local
```bash
DOMINIPAY_TOKEN=seu_token node server.js
# abre http://localhost:3000
```
Requer Node 18+ (usa `fetch` nativo). Sem dependências para instalar.

## Publicar (escolha uma hospedagem)
- **Render / Railway / Fly.io**: crie um Web Service a partir desta pasta, comando de start `node server.js`, e cadastre as variáveis de ambiente acima.
- **VPS própria**: `node server.js` atrás de um proxy HTTPS (Caddy/Nginx).
- Depois de publicar, aponte o domínio e defina `PUBLIC_URL` com o endereço final.

## Segurança
- Nunca coloque o token no código, no chat ou em arquivo versionado. Só na variável de ambiente da hospedagem.
- Se o token vazar, gere outro no painel da DominiPay e troque a variável.
